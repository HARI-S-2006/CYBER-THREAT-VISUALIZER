"""Versioned network event schema for the Cyber Threat Visualizer."""
import time
import uuid
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, field_validator
from enum import Enum


class SourceMode(str, Enum):
    """Source mode for event origin tracking."""
    LIVE_CAPTURE = "LIVE_CAPTURE"
    SIMULATION = "SYNTHETIC"
    BASELINE = "BASELINE"


class Severity(str, Enum):
    """Threat severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Protocol(str, Enum):
    """Network protocols."""
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    UNKNOWN = "UNKNOWN"


class NetworkEvent(BaseModel):
    """Standardized network event schema v1.0."""
    
    # Schema versioning
    schema_version: str = Field(default="1.0", description="Event schema version")
    
    # Unique identification
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8], description="Unique event ID")
    
    # Timestamp (UTC ISO 8601)
    timestamp: str = Field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), description="UTC timestamp")
    
    # Source mode
    source_mode: SourceMode = Field(default=SourceMode.LIVE_CAPTURE, description="Event source mode")
    
    # Network identifiers
    source_ip: str = Field(..., description="Source IP address")
    destination_ip: str = Field(..., description="Destination IP address")
    source_port: int = Field(ge=0, le=65535, default=0, description="Source port")
    destination_port: int = Field(ge=0, le=65535, default=0, description="Destination port")
    protocol: Protocol = Field(default=Protocol.UNKNOWN, description="Network protocol")
    
    # TCP flags (if applicable)
    tcp_flags: List[str] = Field(default_factory=list, description="TCP flags")
    
    # Packet metadata
    packet_size: int = Field(ge=0, default=0, description="Total packet size in bytes")
    payload_size: int = Field(ge=0, default=0, description="Payload size in bytes")
    interface: Optional[str] = Field(default=None, description="Network interface name")
    
    # Detection results
    anomaly: bool = Field(default=False, description="Whether event is anomalous")
    attack_type: Optional[str] = Field(default=None, description="Detected attack type")
    severity: Severity = Field(default=Severity.LOW, description="Threat severity")
    detection_source: str = Field(default="BASELINE", description="Detection source (ML/RULE)")
    
    # Optional GeoIP enrichment
    source_lat: Optional[float] = Field(default=None, ge=-90, le=90)
    source_lon: Optional[float] = Field(default=None, ge=-180, le=180)
    dest_lat: Optional[float] = Field(default=None, ge=-90, le=90)
    dest_lon: Optional[float] = Field(default=None, ge=-180, le=180)
    source_country: Optional[str] = Field(default=None)
    dest_country: Optional[str] = Field(default=None)
    
    # Feature vector (for ML)
    features: Optional[Dict[str, Any]] = Field(default=None, description="ML feature vector")
    
    # Additional metadata
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    @field_validator('source_ip', 'destination_ip')
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Basic IP validation."""
        if not v:
            return "0.0.0.0"
        parts = v.split('.')
        if len(parts) != 4:
            return "0.0.0.0"
        for part in parts:
            try:
                if not 0 <= int(part) <= 255:
                    return "0.0.0.0"
            except ValueError:
                return "0.0.0.0"
        return v
    
    @field_validator('tcp_flags')
    @classmethod
    def validate_tcp_flags(cls, v: List[str]) -> List[str]:
        """Validate TCP flags."""
        valid_flags = {'SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG', 'ECE', 'CWR'}
        return [f for f in v if f in valid_flags]
    
    class Config:
        use_enum_values = True
        json_schema_extra = {
            "example": {
                "schema_version": "1.0",
                "event_id": "a1b2c3d4",
                "timestamp": "2026-12-31T12:00:00Z",
                "source_mode": "LIVE_CAPTURE",
                "source_ip": "192.168.1.10",
                "destination_ip": "192.168.1.20",
                "source_port": 50000,
                "destination_port": 8080,
                "protocol": "TCP",
                "tcp_flags": ["SYN"],
                "packet_size": 64,
                "payload_size": 0,
                "interface": "Ethernet",
                "anomaly": False,
                "attack_type": None,
                "severity": "LOW",
                "detection_source": "BASELINE"
            }
        }


class ThreatEvent(BaseModel):
    """Enhanced threat event for threat channel."""
    
    schema_version: str = "1.0"
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: str = Field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    source_mode: SourceMode = SourceMode.SIMULATION
    
    # Network
    source_ip: str
    destination_ip: str
    source_port: int = 0
    destination_port: int = 0
    protocol: Protocol = Protocol.UNKNOWN
    
    # Threat classification
    anomaly: bool = True
    threat_type: str = "UNKNOWN"
    threat_score: float = Field(ge=0.0, le=1.0, default=0.0)
    severity: Severity = Severity.MEDIUM
    detection_source: str = "ML"
    
    # GeoIP
    source_lat: float = 0.0
    source_lon: float = 0.0
    dest_lat: float = 0.0
    dest_lon: float = 0.0
    source_country: str = "Unknown"
    dest_country: str = "Unknown"
    
    # Features
    features: Dict[str, Any] = Field(default_factory=dict)
    
    class Config:
        use_enum_values = True


class StatsEvent(BaseModel):
    """System statistics event."""
    
    schema_version: str = "1.0"
    timestamp: str = Field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    
    packets_per_sec: float = 0.0
    bytes_per_sec: float = 0.0
    active_flows: int = 0
    total_packets: int = 0
    features_extracted: int = 0
    threats_detected: int = 0
    
    class Config:
        use_enum_values = True


def validate_event(event: Dict[str, Any], event_type: str = "network") -> tuple[bool, Optional[BaseModel], Optional[str]]:
    """
    Validate an event against the appropriate schema.
    
    Returns:
        (is_valid, validated_model, error_message)
    """
    try:
        if event_type == "network":
            model = NetworkEvent(**event)
        elif event_type == "threat":
            model = ThreatEvent(**event)
        elif event_type == "stats":
            model = StatsEvent(**event)
        else:
            return False, None, f"Unknown event type: {event_type}"
        
        return True, model, None
    except Exception as e:
        return False, None, str(e)


def create_network_event(
    source_ip: str,
    destination_ip: str,
    source_port: int = 0,
    destination_port: int = 0,
    protocol: Protocol = Protocol.UNKNOWN,
    packet_size: int = 0,
    payload_size: int = 0,
    tcp_flags: Optional[List[str]] = None,
    interface: Optional[str] = None,
    source_mode: SourceMode = SourceMode.LIVE_CAPTURE,
    anomaly: bool = False,
    attack_type: Optional[str] = None,
    severity: Severity = Severity.LOW,
    detection_source: str = "BASELINE",
    features: Optional[Dict[str, Any]] = None,
    geoip: Optional[Dict[str, Any]] = None,
) -> NetworkEvent:
    """Factory function to create a validated network event."""
    event = NetworkEvent(
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
        packet_size=packet_size,
        payload_size=payload_size,
        tcp_flags=tcp_flags or [],
        interface=interface,
        source_mode=source_mode,
        anomaly=anomaly,
        attack_type=attack_type,
        severity=severity,
        detection_source=detection_source,
        features=features,
        source_lat=geoip.get("source_lat") if geoip else None,
        source_lon=geoip.get("source_lon") if geoip else None,
        dest_lat=geoip.get("dest_lat") if geoip else None,
        dest_lon=geoip.get("dest_lon") if geoip else None,
        source_country=geoip.get("source_country") if geoip else None,
        dest_country=geoip.get("dest_country") if geoip else None,
    )
    return event


# TypeScript type definitions for frontend (as comments)
"""
// TypeScript types for frontend use:
export type SourceMode = 'LIVE_CAPTURE' | 'SYNTHETIC' | 'BASELINE';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type Protocol = 'TCP' | 'UDP' | 'ICMP' | 'UNKNOWN';

export interface NetworkEvent {
  schema_version: string;
  event_id: string;
  timestamp: string;
  source_mode: SourceMode;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: Protocol;
  tcp_flags: string[];
  packet_size: number;
  payload_size: number;
  interface?: string;
  anomaly: boolean;
  attack_type?: string;
  severity: Severity;
  detection_source: string;
  source_lat?: number;
  source_lon?: number;
  dest_lat?: number;
  dest_lon?: number;
  source_country?: string;
  dest_country?: string;
  features?: Record<string, any>;
  metadata: Record<string, any>;
}

export interface ThreatEvent {
  schema_version: string;
  event_id: string;
  timestamp: string;
  source_mode: SourceMode;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: Protocol;
  anomaly: boolean;
  threat_type: string;
  threat_score: number;
  severity: Severity;
  detection_source: string;
  source_lat: number;
  source_lon: number;
  dest_lat: number;
  dest_lon: number;
  source_country: string;
  dest_country: string;
  features: Record<string, any>;
}

export interface StatsEvent {
  schema_version: string;
  timestamp: string;
  packets_per_sec: number;
  bytes_per_sec: number;
  active_flows: number;
  total_packets: number;
  features_extracted: number;
  threats_detected: number;
}
"""