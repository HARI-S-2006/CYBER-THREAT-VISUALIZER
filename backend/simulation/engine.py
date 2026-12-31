"""In-process simulation engine for cyber attack scenarios."""
import asyncio
import logging
import random
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Any, Callable, Awaitable
from enum import Enum

from backend.config import settings
from backend.simulation.scenarios import (
    SimulationScenario, 
    ScenarioCategory, 
    Protocol,
    SCENARIOS,
    get_scenario,
    list_scenarios,
)
from backend.simulation.safety import SAFETY_LIMITS, SafetyViolationError
from backend.utils.redis_client import redis_manager

logger = logging.getLogger(__name__)


class SimulationStatus(str, Enum):
    """Simulation status states."""
    IDLE = "IDLE"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    ERROR = "ERROR"


@dataclass
class SimulationConfig:
    """Configuration for a simulation run."""
    scenario_id: str
    rate_pps: int = 20
    duration_sec: int = 30
    target_ip: str = "192.168.1.100"
    target_lat: float = 40.7128
    target_lon: float = -74.0060


@dataclass
class SimulationMetrics:
    """Runtime metrics for a simulation."""
    events_generated: int = 0
    events_published: int = 0
    events_failed: int = 0
    threats_detected: int = 0
    start_time: float = 0
    end_time: Optional[float] = None
    last_event_time: Optional[float] = None


class SimulationEngine:
    """In-process simulation engine with safety enforcement."""
    
    def __init__(self):
        self._status = SimulationStatus.IDLE
        self._config: Optional[SimulationConfig] = None
        self._metrics = SimulationMetrics()
        self._task: Optional[asyncio.Task] = None
        self._scenario: Optional[SimulationScenario] = None
        self._stop_event = asyncio.Event()
        self._event_callbacks: List[Callable[[Dict], Awaitable[None]]] = []
        self._status_callbacks: List[Callable[[SimulationStatus], Awaitable[None]]] = []
        self._lock = asyncio.Lock()
    
    @property
    def status(self) -> SimulationStatus:
        return self._status
    
    @property
    def config(self) -> Optional[SimulationConfig]:
        return self._config
    
    @property
    def metrics(self) -> SimulationMetrics:
        return self._metrics
    
    @property
    def scenario(self) -> Optional[SimulationScenario]:
        return self._scenario
    
    @property
    def is_running(self) -> bool:
        return self._status == SimulationStatus.RUNNING
    
    @property
    def elapsed_seconds(self) -> float:
        if self._metrics.start_time == 0:
            return 0.0
        end = self._metrics.end_time or time.time()
        return end - self._metrics.start_time
    
    def on_event(self, callback: Callable[[Dict], Awaitable[None]]) -> None:
        """Register callback for generated events."""
        self._event_callbacks.append(callback)
    
    def on_status_change(self, callback: Callable[[SimulationStatus], Awaitable[None]]) -> None:
        """Register callback for status changes."""
        self._status_callbacks.append(callback)
    
    def _set_status(self, status: SimulationStatus) -> None:
        """Update status and notify callbacks."""
        if self._status != status:
            self._status = status
            logger.info(f"Simulation status: {status.value}")
            for callback in self._status_callbacks:
                try:
                    asyncio.create_task(callback(status))
                except Exception as e:
                    logger.error(f"Status callback error: {e}")
    
    def get_available_scenarios(self) -> List[Dict[str, Any]]:
        """Get list of available scenarios with metadata."""
        return [
            {
                "id": s.id,
                "name": s.name,
                "category": s.category.value,
                "description": s.description,
                "protocol": s.protocol.value,
                "default_port": s.default_dst_port,
                "threat_type": s.threat_type,
                "is_baseline": s.is_baseline,
            }
            for s in list_scenarios()
        ]
    
    def get_scenarios_by_category(self) -> Dict[str, List[Dict[str, Any]]]:
        """Get scenarios grouped by category."""
        result = {}
        for cat in ScenarioCategory:
            result[cat.value] = [
                {
                    "id": s.id,
                    "name": s.name,
                    "description": s.description,
                    "protocol": s.protocol.value,
                    "default_port": s.default_dst_port,
                    "threat_type": s.threat_type,
                    "is_baseline": s.is_baseline,
                }
                for s in list_scenarios(cat)
            ]
        return result
    
    async def start(
        self,
        scenario_id: str,
        rate_pps: int = 20,
        duration_sec: int = 30,
        target_ip: str = "192.168.1.100",
        target_lat: float = 40.7128,
        target_lon: float = -74.0060,
    ) -> Dict[str, Any]:
        """Start a simulation with safety validation."""
        async with self._lock:
            # Prevent duplicate starts
            if self._status == SimulationStatus.RUNNING:
                raise SafetyViolationError("Simulation already running. Stop current simulation first.")
            
            # Validate scenario exists
            scenario = get_scenario(scenario_id)
            if not scenario:
                raise SafetyViolationError(f"Unknown scenario: {scenario_id}")
            
            # Validate safety limits
            try:
                rate_pps = SAFETY_LIMITS.validate_rate(rate_pps)
                duration_sec = SAFETY_LIMITS.validate_duration(duration_sec)
                SAFETY_LIMITS.validate_total_events(rate_pps, duration_sec)
                
                if not SAFETY_LIMITS.validate_target(target_ip):
                    raise SafetyViolationError(
                        f"Target {target_ip} not allowed. Only loopback (127.x.x.x) "
                        f"and RFC1918 private addresses (10.x.x.x, 172.16-31.x.x, 192.168.x.x) permitted."
                    )
            except SafetyViolationError:
                raise
            except Exception as e:
                raise SafetyViolationError(f"Validation error: {e}")
            
            # Initialize
            self._config = SimulationConfig(
                scenario_id=scenario_id,
                rate_pps=rate_pps,
                duration_sec=duration_sec,
                target_ip=target_ip,
                target_lat=target_lat,
                target_lon=target_lon,
            )
            self._scenario = scenario
            self._metrics = SimulationMetrics()
            self._stop_event.clear()
            
            # Update status
            self._set_status(SimulationStatus.STARTING)
            
            # Ensure Redis connection
            try:
                await redis_manager.connect()
            except Exception as e:
                self._set_status(SimulationStatus.ERROR)
                raise SafetyViolationError(f"Redis connection failed: {e}")
            
            # Start simulation task
            self._task = asyncio.create_task(self._run_simulation())
            
            return {
                "status": "started",
                "scenario": scenario_id,
                "rate_pps": rate_pps,
                "duration_sec": duration_sec,
                "target_ip": target_ip,
                "estimated_events": rate_pps * duration_sec,
            }
    
    async def stop(self) -> Dict[str, Any]:
        """Stop the running simulation."""
        async with self._lock:
            if self._status not in (SimulationStatus.RUNNING, SimulationStatus.STARTING):
                return {"status": "not_running", "message": "No simulation to stop"}
            
            self._set_status(SimulationStatus.STOPPING)
            self._stop_event.set()
            
            # Wait for task to finish
            if self._task:
                try:
                    await asyncio.wait_for(self._task, timeout=5.0)
                except asyncio.TimeoutError:
                    logger.warning("Simulation task did not stop gracefully")
                    self._task.cancel()
                    try:
                        await self._task
                    except asyncio.CancelledError:
                        pass
            
            self._metrics.end_time = time.time()
            final_status = self._status
            self._set_status(SimulationStatus.STOPPED)
            
            return {
                "status": "stopped",
                "events_generated": self._metrics.events_generated,
                "events_published": self._metrics.events_published,
                "threats_detected": self._metrics.threats_detected,
                "duration_sec": round(self.elapsed_seconds, 1),
            }
    
    async def reset(self) -> Dict[str, Any]:
        """Reset simulation state."""
        async with self._lock:
            await self.stop()
            
            self._config = None
            self._scenario = None
            self._metrics = SimulationMetrics()
            self._stop_event.clear()
            self._set_status(SimulationStatus.IDLE)
            
            return {"status": "reset", "is_running": False}
    
    def get_status(self) -> Dict[str, Any]:
        """Get current simulation status."""
        return {
            "status": self._status.value,
            "is_running": self.is_running,
            "scenario": self._config.scenario_id if self._config else None,
            "scenario_name": self._scenario.name if self._scenario else None,
            "elapsed_seconds": round(self.elapsed_seconds, 1),
            "config": {
                "rate_pps": self._config.rate_pps if self._config else None,
                "duration_sec": self._config.duration_sec if self._config else None,
                "target_ip": self._config.target_ip if self._config else None,
            } if self._config else None,
            "metrics": {
                "events_generated": self._metrics.events_generated,
                "events_published": self._metrics.events_published,
                "events_failed": self._metrics.events_failed,
                "threats_detected": self._metrics.threats_detected,
            },
        }
    
    async def _run_simulation(self) -> None:
        """Main simulation loop."""
        try:
            self._metrics.start_time = time.time()
            self._set_status(SimulationStatus.RUNNING)
            
            scenario = self._scenario
            config = self._config
            
            if not scenario or not config:
                raise RuntimeError("Simulation not properly configured")
            
            # Calculate timing
            interval = 1.0 / config.rate_pps
            end_time = self._metrics.start_time + config.duration_sec
            
            logger.info(
                f"Starting {scenario.name} simulation: "
                f"{config.rate_pps} pps for {config.duration_sec}s "
                f"(~{config.rate_pps * config.duration_sec} events)"
            )
            
            # Pre-generate source IPs for variety
            src_ips = [self._random_ip() for _ in range(100)]
            src_ip_idx = 0
            
            # For port scans, track current port
            current_port = 1
            
            while time.time() < end_time and not self._stop_event.is_set():
                loop_start = time.time()
                
                try:
                    # Generate event based on scenario
                    event = await self._generate_event(
                        scenario=scenario,
                        config=config,
                        src_ip=src_ips[src_ip_idx % len(src_ips)],
                        current_port=current_port,
                    )
                    src_ip_idx += 1
                    
                    # For port scans, increment port
                    if scenario.category == ScenarioCategory.PORT_SCAN:
                        current_port = (current_port % 65535) + 1
                    
                    # Publish event
                    await self._publish_event(event)
                    self._metrics.events_generated += 1
                    self._metrics.events_published += 1
                    self._metrics.last_event_time = time.time()
                    
                    # Notify callbacks
                    for callback in self._event_callbacks:
                        try:
                            await callback(event)
                        except Exception as e:
                            logger.error(f"Event callback error: {e}")
                    
                except Exception as e:
                    logger.error(f"Event generation error: {e}")
                    self._metrics.events_failed += 1
                
                # Rate limiting
                elapsed = time.time() - loop_start
                sleep_time = max(0, interval - elapsed)
                if sleep_time > 0:
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=sleep_time)
                        break  # Stop event was set
                    except asyncio.TimeoutError:
                        pass  # Normal timeout, continue loop
            
            # Simulation completed normally
            self._metrics.end_time = time.time()
            if self._status == SimulationStatus.RUNNING:
                self._set_status(SimulationStatus.STOPPED)
                logger.info(
                    f"Simulation completed: {self._metrics.events_generated} events "
                    f"in {self.elapsed_seconds:.1f}s"
                )
        
        except asyncio.CancelledError:
            logger.info("Simulation cancelled")
            self._metrics.end_time = time.time()
            self._set_status(SimulationStatus.STOPPED)
        except Exception as e:
            logger.error(f"Simulation error: {e}")
            self._metrics.end_time = time.time()
            self._set_status(SimulationStatus.ERROR)
    
    async def _generate_event(
        self,
        scenario: SimulationScenario,
        config: SimulationConfig,
        src_ip: str,
        current_port: int,
    ) -> Dict[str, Any]:
        """Generate a single event based on scenario."""
        now = time.time()
        src_lat, src_lon = self._random_coordinates()
        
        # Base flow features
        flow = {
            "flow_id": str(uuid.uuid4()),
            "src_ip": src_ip,
            "dst_ip": config.target_ip,
            "src_port": random.randint(1024, 65535),
            "dst_port": scenario.default_dst_port,
            "protocol": scenario.protocol.value,
            "bytes_total": random.randint(40, 1500),
            "start_time": now,
            "length": random.randint(40, 1500),
            "source_mode": "SIMULATION",
            "is_baseline": scenario.is_baseline,
        }
        
        # Apply scenario-specific feature overrides
        for key, value in scenario.feature_overrides.items():
            if key in flow:
                flow[key] = value
            else:
                # These are computed features
                pass
        
        # Add computed features for the detection pipeline
        # These match FEATURE_COLUMNS from ml/model.py
        packet_rate = scenario.feature_overrides.get("packet_rate", config.rate_pps)
        bytes_fwd = scenario.feature_overrides.get("bytes_fwd", flow.get("bytes_total", 500))
        bytes_bwd = scenario.feature_overrides.get("bytes_bwd", 0)
        
        features = {
            **flow,
            # ML features
            "duration_ms": scenario.feature_overrides.get("duration_ms", 100),
            "packets_fwd": scenario.feature_overrides.get("packets_fwd", 1),
            "packets_bwd": scenario.feature_overrides.get("packets_bwd", 0),
            "bytes_fwd": bytes_fwd,
            "bytes_bwd": bytes_bwd,
            "iat_fwd_mean": scenario.feature_overrides.get("iat_fwd_mean", 1000.0 / packet_rate),
            "iat_fwd_std": scenario.feature_overrides.get("iat_fwd_std", 10.0),
            "iat_bwd_mean": scenario.feature_overrides.get("iat_bwd_mean", 0.0),
            "iat_bwd_std": scenario.feature_overrides.get("iat_bwd_std", 0.0),
            "pkt_len_fwd_mean": scenario.feature_overrides.get("pkt_len_fwd_mean", float(flow.get("bytes_total", 500))),
            "pkt_len_fwd_std": scenario.feature_overrides.get("pkt_len_fwd_std", 0.0),
            "pkt_len_bwd_mean": scenario.feature_overrides.get("pkt_len_bwd_mean", 0.0),
            "pkt_len_bwd_std": scenario.feature_overrides.get("pkt_len_bwd_std", 0.0),
            "tcp_syn_fwd": scenario.feature_overrides.get("tcp_syn_fwd", 0.0),
            "tcp_ack_fwd": scenario.feature_overrides.get("tcp_ack_fwd", 0.0),
            "tcp_fin_fwd": scenario.feature_overrides.get("tcp_fin_fwd", 0.0),
            "tcp_rst_fwd": scenario.feature_overrides.get("tcp_rst_fwd", 0.0),
            "tcp_psh_fwd": scenario.feature_overrides.get("tcp_psh_fwd", 0.0),
            "tcp_syn_bwd": scenario.feature_overrides.get("tcp_syn_bwd", 0.0),
            "tcp_ack_bwd": scenario.feature_overrides.get("tcp_ack_bwd", 0.0),
            "tcp_fin_bwd": scenario.feature_overrides.get("tcp_fin_bwd", 0.0),
            "tcp_rst_bwd": scenario.feature_overrides.get("tcp_rst_bwd", 0.0),
            "tcp_psh_bwd": scenario.feature_overrides.get("tcp_psh_bwd", 0.0),
            "payload_entropy_fwd_mean": scenario.feature_overrides.get("payload_entropy_fwd_mean", 7.0),
            "payload_entropy_bwd_mean": scenario.feature_overrides.get("payload_entropy_bwd_mean", 0.0),
            "protocol_encoded": {"TCP": 6, "UDP": 17, "ICMP": 1}.get(scenario.protocol.value, 0),
            "src_port_category": self._port_category(flow["src_port"]),
            "dst_port_category": self._port_category(flow["dst_port"]),
            
            # GeoIP
            "src_lat": src_lat,
            "src_lon": src_lon,
            "dst_lat": config.target_lat,
            "dst_lon": config.target_lon,
            "src_country": "Unknown",
            "dst_country": "Unknown",
            "src_city": "Unknown",
            "dst_city": "Unknown",
            
            # Detection fields (will be filled by ML pipeline)
            "anomaly": False,
            "threat_score": 0.0,
            "threat_type": scenario.threat_type,
            "threat_details": {},
        }
        
        return features
    
    async def _publish_event(self, event: Dict[str, Any]) -> None:
        """Publish event to Redis channels."""
        import json
        
        # Publish to features channel (for ML processing)
        await redis_manager.publish_json(settings.channel_features, event)
        await redis_manager.xadd(settings.channel_features, {"data": json.dumps(event)}, maxlen=10000)
        
        # If this is baseline traffic, don't generate threat
        if event.get("is_baseline", False):
            return
        
        # For attack scenarios, also publish threat (70% chance)
        if random.random() > 0.3:
            threat = {
                **event,
                "anomaly": True,
                "threat_type": event.get("threat_type", "UNKNOWN"),
                "threat_score": random.uniform(0.7, 0.99),
                "threat_level": "HIGH" if random.random() > 0.1 else "CRITICAL",
                "timestamp": time.time(),
                "features": event,
            }
            
            await redis_manager.publish_json(settings.channel_threats, threat)
            await redis_manager.xadd(settings.channel_threats, {"data": json.dumps(threat)}, maxlen=10000)
            
            self._metrics.threats_detected += 1
        
        # Publish stats periodically
        if self._metrics.events_generated % 10 == 0:
            stats = {
                "packets_per_sec": self._config.rate_pps if self._config else 0,
                "bytes_per_sec": self._config.rate_pps * 500 if self._config else 0,
                "active_flows": random.randint(100, 500),
                "timestamp": time.time(),
            }
            await redis_manager.publish_json(settings.channel_stats, stats)
            await redis_manager.xadd(settings.channel_stats, {"data": json.dumps(stats)}, maxlen=10000)
            
            system_stats = {
                "packets_per_sec": self._config.rate_pps if self._config else 0,
                "total_packets": self._metrics.events_generated,
                "features_extracted": self._metrics.events_generated,
                "active_flows": random.randint(100, 500),
                "threats_detected": self._metrics.threats_detected,
                "anomaly_rate": self._metrics.threats_detected / max(1, self._metrics.events_generated),
            }
            await redis_manager.set("system:stats", json.dumps(system_stats))
    
    @staticmethod
    def _random_ip() -> str:
        """Generate a random IP address."""
        return f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
    
    @staticmethod
    def _random_coordinates() -> tuple:
        """Generate random latitude/longitude."""
        return random.uniform(-90, 90), random.uniform(-180, 180)
    
    @staticmethod
    def _port_category(port: int) -> int:
        """Categorize port: 0=well-known, 1=registered, 2=dynamic."""
        if port < 1024:
            return 0
        elif port < 49152:
            return 1
        return 2


# Global simulation engine instance
simulation_engine = SimulationEngine()