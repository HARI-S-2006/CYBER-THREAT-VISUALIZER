"""Attack simulation scenarios for the Cyber Threat Visualizer."""
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from enum import Enum


class ScenarioCategory(str, Enum):
    """Categories of attack scenarios."""
    BASELINE = "baseline"
    DDOS = "ddos"
    PORT_SCAN = "portscan"
    BRUTE_FORCE = "bruteforce"
    ANOMALY = "anomaly"


class Protocol(str, Enum):
    """Network protocols."""
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"


@dataclass(frozen=True)
class SimulationScenario:
    """Definition of an attack simulation scenario."""
    id: str
    name: str
    category: ScenarioCategory
    description: str
    protocol: Protocol
    default_dst_port: int
    threat_type: str
    # Feature overrides for this scenario
    feature_overrides: Dict[str, float] = field(default_factory=dict)
    # Weight for anomaly scoring (higher = more likely to be flagged)
    anomaly_weight: float = 1.0
    # Whether this is baseline/normal traffic
    is_baseline: bool = False


# Predefined attack scenarios
SCENARIOS: Dict[str, SimulationScenario] = {
    # Baseline / Normal Traffic
    "normal": SimulationScenario(
        id="normal",
        name="Normal Baseline Traffic",
        category=ScenarioCategory.BASELINE,
        description="Normal web browsing and API traffic patterns",
        protocol=Protocol.TCP,
        default_dst_port=443,
        threat_type="NORMAL",
        is_baseline=True,
        anomaly_weight=0.1,
        feature_overrides={
            "packet_rate": 10,
            "bytes_fwd": 50000,
            "bytes_bwd": 40000,
            "payload_entropy_fwd_mean": 7.2,
            "payload_entropy_bwd_mean": 7.0,
            "tcp_syn_fwd": 0.02,
            "tcp_ack_fwd": 0.95,
        }
    ),
    
    # DDoS / Flood Attacks
    "syn_flood": SimulationScenario(
        id="syn_flood",
        name="SYN Flood Pattern",
        category=ScenarioCategory.DDOS,
        description="High-rate TCP SYN packets to overwhelm connection tables",
        protocol=Protocol.TCP,
        default_dst_port=443,
        threat_type="SYN_FLOOD",
        anomaly_weight=2.5,
        feature_overrides={
            "packet_rate": 5000,
            "bytes_fwd": 60,
            "bytes_bwd": 0,
            "pkt_len_fwd_mean": 60,
            "pkt_len_bwd_mean": 0,
            "iat_fwd_mean": 0.2,
            "iat_fwd_std": 0.05,
            "tcp_syn_fwd": 1.0,
            "tcp_ack_fwd": 0.0,
            "tcp_psh_fwd": 0.0,
            "payload_entropy_fwd_mean": 0.0,
        }
    ),
    
    "udp_flood": SimulationScenario(
        id="udp_flood",
        name="UDP Flood Pattern",
        category=ScenarioCategory.DDOS,
        description="High-volume UDP packets to random ports",
        protocol=Protocol.UDP,
        default_dst_port=53,
        threat_type="UDP_FLOOD",
        anomaly_weight=2.3,
        feature_overrides={
            "packet_rate": 10000,
            "bytes_fwd": 1500,
            "bytes_bwd": 0,
            "pkt_len_fwd_mean": 1500,
            "pkt_len_bwd_mean": 0,
            "iat_fwd_mean": 0.1,
            "iat_fwd_std": 0.02,
            "payload_entropy_fwd_mean": 7.9,
        }
    ),
    
    "icmp_flood": SimulationScenario(
        id="icmp_flood",
        name="ICMP Flood Pattern",
        category=ScenarioCategory.DDOS,
        description="ICMP echo request flood (ping flood)",
        protocol=Protocol.ICMP,
        default_dst_port=0,
        threat_type="ICMP_FLOOD",
        anomaly_weight=2.0,
        feature_overrides={
            "packet_rate": 5000,
            "bytes_fwd": 84,
            "bytes_bwd": 0,
            "pkt_len_fwd_mean": 84,
            "iat_fwd_mean": 0.2,
            "payload_entropy_fwd_mean": 0.0,
        }
    ),
    
    "http_flood": SimulationScenario(
        id="http_flood",
        name="HTTP Flood Pattern",
        category=ScenarioCategory.DDOS,
        description="High-rate HTTP GET/POST requests",
        protocol=Protocol.TCP,
        default_dst_port=80,
        threat_type="HTTP_FLOOD",
        anomaly_weight=2.2,
        feature_overrides={
            "packet_rate": 2000,
            "bytes_fwd": 800,
            "bytes_bwd": 2000,
            "pkt_len_fwd_mean": 800,
            "pkt_len_bwd_mean": 2000,
            "iat_fwd_mean": 0.5,
            "tcp_syn_fwd": 0.15,
            "tcp_ack_fwd": 0.85,
            "payload_entropy_fwd_mean": 6.5,
        }
    ),
    
    # Port Scanning
    "syn_scan": SimulationScenario(
        id="syn_scan",
        name="SYN Port Scan",
        category=ScenarioCategory.PORT_SCAN,
        description="TCP SYN scan across port range",
        protocol=Protocol.TCP,
        default_dst_port=22,
        threat_type="PORT_SCAN_SYN",
        anomaly_weight=2.0,
        feature_overrides={
            "packet_rate": 100,
            "bytes_fwd": 60,
            "bytes_bwd": 0,
            "pkt_len_fwd_mean": 60,
            "iat_fwd_mean": 10,
            "iat_fwd_std": 5,
            "tcp_syn_fwd": 1.0,
            "tcp_ack_fwd": 0.0,
            "payload_entropy_fwd_mean": 0.0,
            "dst_port_category": 2,  # Dynamic ports
        }
    ),
    
    "connect_scan": SimulationScenario(
        id="connect_scan",
        name="TCP Connect Scan",
        category=ScenarioCategory.PORT_SCAN,
        description="Full TCP connection scan",
        protocol=Protocol.TCP,
        default_dst_port=80,
        threat_type="PORT_SCAN_CONNECT",
        anomaly_weight=1.8,
        feature_overrides={
            "packet_rate": 50,
            "bytes_fwd": 60,
            "bytes_bwd": 60,
            "pkt_len_fwd_mean": 60,
            "pkt_len_bwd_mean": 60,
            "iat_fwd_mean": 20,
            "tcp_syn_fwd": 0.5,
            "tcp_ack_fwd": 0.5,
        }
    ),
    
    "udp_scan": SimulationScenario(
        id="udp_scan",
        name="UDP Port Scan",
        category=ScenarioCategory.PORT_SCAN,
        description="UDP port scan with ICMP unreachable responses",
        protocol=Protocol.UDP,
        default_dst_port=161,
        threat_type="PORT_SCAN_UDP",
        anomaly_weight=1.7,
        feature_overrides={
            "packet_rate": 200,
            "bytes_fwd": 100,
            "pkt_len_fwd_mean": 100,
            "iat_fwd_mean": 5,
            "payload_entropy_fwd_mean": 4.0,
        }
    ),
    
    # Brute Force
    "ssh_bruteforce": SimulationScenario(
        id="ssh_bruteforce",
        name="SSH Brute Force",
        category=ScenarioCategory.BRUTE_FORCE,
        description="Repeated SSH authentication attempts",
        protocol=Protocol.TCP,
        default_dst_port=22,
        threat_type="BRUTE_FORCE_SSH",
        anomaly_weight=2.2,
        feature_overrides={
            "packet_rate": 5,
            "bytes_fwd": 400,
            "bytes_bwd": 200,
            "pkt_len_fwd_mean": 400,
            "pkt_len_bwd_mean": 200,
            "iat_fwd_mean": 2000,
            "tcp_syn_fwd": 0.3,
            "tcp_ack_fwd": 0.7,
            "payload_entropy_fwd_mean": 7.5,
        }
    ),
    
    "rdp_bruteforce": SimulationScenario(
        id="rdp_bruteforce",
        name="RDP Brute Force",
        category=ScenarioCategory.BRUTE_FORCE,
        description="Repeated RDP authentication attempts",
        protocol=Protocol.TCP,
        default_dst_port=3389,
        threat_type="BRUTE_FORCE_RDP",
        anomaly_weight=2.3,
        feature_overrides={
            "packet_rate": 10,
            "bytes_fwd": 1500,
            "bytes_bwd": 1000,
            "pkt_len_fwd_mean": 1500,
            "pkt_len_bwd_mean": 1000,
            "iat_fwd_mean": 1000,
            "tcp_syn_fwd": 0.2,
            "tcp_ack_fwd": 0.8,
        }
    ),
    
    # High-Volume Anomaly
    "high_volume": SimulationScenario(
        id="high_volume",
        name="High-Volume Traffic Anomaly",
        category=ScenarioCategory.ANOMALY,
        description="Massive data transfer exceeding normal baselines",
        protocol=Protocol.TCP,
        default_dst_port=443,
        threat_type="HIGH_VOLUME",
        anomaly_weight=2.5,
        feature_overrides={
            "packet_rate": 500,
            "bytes_fwd": 10000000,
            "bytes_bwd": 1000000,
            "pkt_len_fwd_mean": 1460,
            "pkt_len_bwd_mean": 1460,
            "iat_fwd_mean": 2,
            "fwd_byte_ratio": 0.95,
            "payload_entropy_fwd_mean": 7.8,
        }
    ),
    
    "data_exfil": SimulationScenario(
        id="data_exfil",
        name="Data Exfiltration Pattern",
        category=ScenarioCategory.ANOMALY,
        description="Large outbound transfer with high entropy",
        protocol=Protocol.TCP,
        default_dst_port=443,
        threat_type="DATA_EXFILTRATION",
        anomaly_weight=2.7,
        feature_overrides={
            "packet_rate": 100,
            "bytes_fwd": 50000000,
            "bytes_bwd": 100000,
            "pkt_len_fwd_mean": 1460,
            "pkt_len_bwd_mean": 500,
            "iat_fwd_mean": 10,
            "fwd_byte_ratio": 0.99,
            "payload_entropy_fwd_mean": 7.95,
        }
    ),
    
    "c2_beacon": SimulationScenario(
        id="c2_beacon",
        name="C2 Beaconing Pattern",
        category=ScenarioCategory.ANOMALY,
        description="Regular low-volume callbacks to command server",
        protocol=Protocol.TCP,
        default_dst_port=8080,
        threat_type="C2_BEACONING",
        anomaly_weight=2.0,
        feature_overrides={
            "packet_rate": 0.1,
            "bytes_fwd": 200,
            "bytes_bwd": 500,
            "pkt_len_fwd_mean": 200,
            "pkt_len_bwd_mean": 500,
            "iat_fwd_mean": 60000,  # 60 second intervals
            "iat_fwd_std": 1000,    # Low jitter
            "payload_entropy_fwd_mean": 6.0,
        }
    ),
}


def list_scenarios(category: Optional[ScenarioCategory] = None) -> List[SimulationScenario]:
    """List all scenarios, optionally filtered by category."""
    scenarios = list(SCENARIOS.values())
    if category:
        scenarios = [s for s in scenarios if s.category == category]
    return sorted(scenarios, key=lambda s: (s.category.value, s.name))


def get_scenario(scenario_id: str) -> Optional[SimulationScenario]:
    """Get a scenario by ID."""
    return SCENARIOS.get(scenario_id)


def get_scenarios_by_category() -> Dict[ScenarioCategory, List[SimulationScenario]]:
    """Get scenarios grouped by category."""
    result = {}
    for cat in ScenarioCategory:
        result[cat] = list_scenarios(cat)
    return result