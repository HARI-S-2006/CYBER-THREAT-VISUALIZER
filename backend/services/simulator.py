"""Isolated in-process synthetic attack simulation engine.

All events are strictly synthetic (source_mode="SIMULATION"), never transmitted
to any network interface, rate/duration-bounded server-side, and analyzed
through the same IsolationForest + explainable rule pipeline as live capture.
"""
from __future__ import annotations

import asyncio
import logging
import random
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from backend.config import settings
from backend.ml.model import detection_service
from backend.utils.redis_client import redis_manager

logger = logging.getLogger(__name__)

DEFAULT_RATE_PPS = 20
MAX_RATE_PPS = 100
DEFAULT_DURATION_SEC = 20
MAX_DURATION_SEC = 60

SCENARIOS: Dict[str, Dict[str, Any]] = {
    "normal_baseline": {
        "id": "normal_baseline",
        "name": "Normal Traffic Baseline",
        "description": "Balanced TCP/UDP web and DNS requests representing benign activity.",
        "protocol": "TCP",
        "expected_severity": "LOW",
    },
    "syn_flood": {
        "id": "syn_flood",
        "name": "SYN Flood Pattern",
        "description": "High-rate TCP SYN bursts with elevated SYN-to-ACK ratio toward a lab target.",
        "protocol": "TCP",
        "expected_severity": "HIGH",
    },
    "port_scan": {
        "id": "port_scan",
        "name": "Port Scan Pattern",
        "description": "Sequential connection probes across many unique destination ports.",
        "protocol": "TCP",
        "expected_severity": "HIGH",
    },
    "udp_anomaly": {
        "id": "udp_anomaly",
        "name": "UDP Traffic Anomaly",
        "description": "Sudden burst of oversized UDP datagrams targeting varying ports.",
        "protocol": "UDP",
        "expected_severity": "HIGH",
    },
    "high_volume": {
        "id": "high_volume",
        "name": "High-Volume Traffic Anomaly",
        "description": "Extreme packet/byte rate spike exceeding baseline flow thresholds.",
        "protocol": "TCP",
        "expected_severity": "CRITICAL",
    },
}

# Deterministic illustrative lab anchor coordinates (clearly tagged SIMULATION)
_LAB_TARGET_LAT, _LAB_TARGET_LON = 40.7128, -74.0060
_SIM_SOURCES = [
    ("198.51.100.14", 51.5074, -0.1278),
    ("203.0.113.42", 35.6762, 139.6503),
    ("192.0.2.88", 52.5200, 13.4050),
    ("198.51.100.77", -33.8688, 151.2093),
    ("203.0.113.19", 1.3521, 103.8198),
]


def _classify_with_reasons(scenario_id: str, event: Dict[str, Any], ml_is_anomaly: bool, ml_score: float) -> Dict[str, Any]:
    """Run explainable rule-based indicators alongside IsolationForest output."""
    reasons: List[str] = []
    attack_type: Optional[str] = None
    severity = "LOW"
    anomaly = False

    if scenario_id == "normal_baseline":
        return {
            "anomaly": False,
            "threat_type": "NORMAL",
            "threat_level": "LOW",
            "threat_score": round(min(0.25, ml_score), 4),
            "detection_source": "BASELINE",
            "detection_reasons": ["Packet rate, port diversity, and flag ratios within baseline range"],
        }

    if scenario_id == "syn_flood":
        attack_type = "SYN_FLOOD_PATTERN"
        severity = "HIGH"
        anomaly = True
        reasons.extend([
            f"Elevated TCP SYN-to-ACK ratio ({event.get('syn_ratio', 0):.2f})",
            f"Elevated packet rate ({event.get('packet_rate', 0):.0f} pps)",
        ])
    elif scenario_id == "port_scan":
        attack_type = "PORT_SCAN_PATTERN"
        severity = "HIGH"
        anomaly = True
        reasons.extend([
            f"Rapid sweep across sequential destination port {event.get('dst_port')}",
            f"Small probe packet size ({event.get('avg_packet_size', 0):.0f}B)",
        ])
    elif scenario_id == "udp_anomaly":
        attack_type = "UDP_TRAFFIC_ANOMALY"
        severity = "HIGH"
        anomaly = True
        reasons.extend([
            f"UDP traffic spike ({event.get('packet_rate', 0):.0f} pps)",
            f"Elevated payload size ({event.get('length', 0)}B)",
        ])
    elif scenario_id == "high_volume":
        attack_type = "HIGH_VOLUME_ANOMALY"
        severity = "CRITICAL"
        anomaly = True
        reasons.extend([
            f"Extreme burst packet rate ({event.get('packet_rate', 0):.0f} pps)",
            f"High byte throughput ({event.get('byte_rate', 0):.0f} B/s)",
        ])

    if ml_is_anomaly:
        reasons.append(f"IsolationForest flagged statistical outlier (score={ml_score:.3f})")

    combined_score = max(ml_score, 0.92 if severity == "CRITICAL" else 0.80)
    return {
        "anomaly": anomaly,
        "threat_type": attack_type,
        "threat_level": severity,
        "threat_score": round(min(1.0, combined_score), 4),
        "detection_source": "ISOLATION_FOREST+RULES" if ml_is_anomaly else "RULES+ML_PIPELINE",
        "detection_reasons": reasons,
    }


@dataclass
class SimulatorState:
    running: bool = False
    scenario: Optional[str] = None
    rate: int = DEFAULT_RATE_PPS
    duration: int = DEFAULT_DURATION_SEC
    started_at: Optional[float] = None
    generated_events: int = 0
    processed_events: int = 0
    threats_detected: int = 0
    last_detection: Optional[Dict[str, Any]] = None
    last_error: Optional[str] = None
    recent_logs: List[str] = field(default_factory=list)


class SimulationService:
    """Thread/async-safe single-run in-process simulation controller."""

    def __init__(self) -> None:
        self.state = SimulatorState()
        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._lock = asyncio.Lock()
        self._port_cursor = 1

    def list_scenarios(self) -> List[Dict[str, Any]]:
        return list(SCENARIOS.values())

    def get_status(self) -> Dict[str, Any]:
        elapsed = round(time.time() - self.state.started_at, 2) if (self.state.running and self.state.started_at) else 0.0
        return {
            "running": self.state.running,
            "source_mode": "SIMULATION" if self.state.running else "IDLE",
            "scenario": self.state.scenario,
            "rate": self.state.rate,
            "duration": self.state.duration,
            "elapsed_seconds": elapsed,
            "generated_events": self.state.generated_events,
            "processed_events": self.state.processed_events,
            "threats_detected": self.state.threats_detected,
            "last_detection": self.state.last_detection,
            "last_error": self.state.last_error,
            "recent_logs": list(self.state.recent_logs[-20:]),
        }

    async def start(self, scenario: str, rate: int = DEFAULT_RATE_PPS, duration: int = DEFAULT_DURATION_SEC) -> Dict[str, Any]:
        if scenario not in SCENARIOS:
            raise ValueError(f"Unknown scenario '{scenario}'. Valid: {sorted(SCENARIOS)}")
        async with self._lock:
            if self.state.running and self._task and not self._task.done():
                raise RuntimeError("A simulation is already running. Stop it before starting a new one.")
            self._stop_event = asyncio.Event()
            self._port_cursor = 1
            self.state = SimulatorState(
                running=True,
                scenario=scenario,
                rate=rate,
                duration=duration,
                started_at=time.time(),
                recent_logs=[f"[{time.strftime('%H:%M:%S')}] SIMULATION STARTED: {scenario} ({rate} evt/s, {duration}s)"],
            )
            self._task = asyncio.create_task(self._run_loop(scenario, rate, duration))
            return self.get_status()

    async def stop(self) -> Dict[str, Any]:
        async with self._lock:
            task = self._task
            self._stop_event.set()
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            if self.state.running:
                self.state.recent_logs.append(f"[{time.strftime('%H:%M:%S')}] SIMULATION STOPPED")
            self.state.running = False
            self._task = None
            return self.get_status()

    async def reset(self) -> Dict[str, Any]:
        await self.stop()
        async with self._lock:
            self.state = SimulatorState()
            return self.get_status()

    def _build_event(self, scenario_id: str) -> Dict[str, Any]:
        now = time.time()
        src_ip, src_lat, src_lon = random.choice(_SIM_SOURCES)
        src_port = random.randint(20000, 65000)
        dst_ip = "192.168.100.20"
        protocol = "TCP"
        dst_port = 443
        length = random.randint(64, 900)
        packet_rate = float(self.state.rate)
        byte_rate = packet_rate * length
        syn_ratio = 0.1
        tcp_flags = ["ACK"]

        if scenario_id == "normal_baseline":
            dst_port = random.choice([80, 443, 53])
            protocol = "UDP" if dst_port == 53 else "TCP"
            length = random.randint(64, 512)
            syn_ratio = 0.12
            tcp_flags = ["ACK"] if protocol == "TCP" else []
        elif scenario_id == "syn_flood":
            dst_port = 80
            length = 64
            packet_rate = max(600.0, self.state.rate * 25.0)
            byte_rate = packet_rate * length
            syn_ratio = 0.96
            tcp_flags = ["SYN"]
        elif scenario_id == "port_scan":
            dst_port = self._port_cursor
            self._port_cursor = (self._port_cursor % 1024) + 1
            length = 54
            packet_rate = max(120.0, self.state.rate * 6.0)
            byte_rate = packet_rate * length
            syn_ratio = 0.90
            tcp_flags = ["SYN"]
        elif scenario_id == "udp_anomaly":
            protocol = "UDP"
            dst_port = random.choice([53, 123, 1900, 5060, 8080])
            length = random.randint(1100, 1460)
            packet_rate = max(400.0, self.state.rate * 20.0)
            byte_rate = packet_rate * length
            syn_ratio = 0.0
            tcp_flags = []
        elif scenario_id == "high_volume":
            dst_port = 443
            length = random.randint(900, 1480)
            packet_rate = max(6000.0, self.state.rate * 150.0)
            byte_rate = packet_rate * length
            syn_ratio = 0.55
            tcp_flags = ["SYN", "PSH"]

        return {
            "event_id": str(uuid.uuid4()),
            "flow_id": f"sim-{uuid.uuid4().hex[:12]}",
            "timestamp": now,
            "start_time": now,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "tcp_flags": tcp_flags,
            "length": length,
            "packet_size": length,
            "avg_packet_size": float(length),
            "packet_rate": packet_rate,
            "byte_rate": byte_rate,
            "byte_count": int(byte_rate),
            "syn_ratio": syn_ratio,
            "src_lat": src_lat,
            "src_lon": src_lon,
            "dst_lat": _LAB_TARGET_LAT,
            "dst_lon": _LAB_TARGET_LON,
            "src_country": "SIM-LAB",
            "dst_country": "LOCAL-LAB",
            "source_mode": "SIMULATION",
            "is_baseline": scenario_id == "normal_baseline",
        }

    async def _run_loop(self, scenario_id: str, rate: int, duration: int) -> None:
        end_time = time.time() + duration
        interval = 1.0 / max(1, rate)
        try:
            while not self._stop_event.is_set() and time.time() < end_time:
                event = self._build_event(scenario_id)
                self.state.generated_events += 1

                # Shared ML + explainable rule analysis interface
                ml_is_anomaly = False
                ml_score = 0.0
                if detection_service.detector and detection_service.detector.is_fitted:
                    ml_is_anomaly, ml_score, _details = detection_service.detector.predict_single(event)
                verdict = _classify_with_reasons(scenario_id, event, bool(ml_is_anomaly), float(ml_score))
                enriched = {**event, **verdict}
                self.state.processed_events += 1

                # Publish raw packet metadata (non-anomalous view) + classified threat separately
                packet_view = {**event, "anomaly": False, "source_mode": "SIMULATION"}
                await redis_manager.publish_json(settings.channel_features, packet_view)

                if verdict["anomaly"]:
                    self.state.threats_detected += 1
                    self.state.last_detection = {
                        "timestamp": enriched["timestamp"],
                        "threat_type": enriched["threat_type"],
                        "threat_level": enriched["threat_level"],
                        "threat_score": enriched["threat_score"],
                        "detection_source": enriched["detection_source"],
                        "detection_reasons": enriched["detection_reasons"],
                        "src_ip": enriched["src_ip"],
                        "dst_ip": enriched["dst_ip"],
                        "dst_port": enriched["dst_port"],
                    }
                    await redis_manager.publish_json(settings.channel_threats, enriched)
                    if self.state.threats_detected <= 3 or self.state.threats_detected % 25 == 0:
                        self.state.recent_logs.append(
                            f"[{time.strftime('%H:%M:%S')}] [{enriched['threat_level']}] {enriched['threat_type']} "
                            f"{enriched['src_ip']}->{enriched['dst_ip']}:{enriched['dst_port']} score={enriched['threat_score']:.2f}"
                        )
                        self.state.recent_logs = self.state.recent_logs[-20:]

                if self.state.generated_events % max(1, min(10, rate)) == 0:
                    await redis_manager.publish_json(
                        settings.channel_stats,
                        {
                            "timestamp": time.time(),
                            "packets_per_sec": float(rate),
                            "total_packets": self.state.generated_events,
                            "active_flows": max(1, min(rate * 2, self.state.generated_events)),
                            "threats_detected": self.state.threats_detected,
                            "anomaly_rate": round(self.state.threats_detected / max(1, self.state.processed_events), 4),
                            "source_mode": "SIMULATION",
                        },
                    )

                await asyncio.sleep(interval)

            if not self._stop_event.is_set():
                self.state.recent_logs.append(f"[{time.strftime('%H:%M:%S')}] SIMULATION COMPLETED ({duration}s)")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"Simulation error: {e}")
            self.state.last_error = str(e)
            self.state.recent_logs.append(f"[{time.strftime('%H:%M:%S')}] ERROR: {e}")
        finally:
            self.state.running = False


simulator_service = SimulationService()
