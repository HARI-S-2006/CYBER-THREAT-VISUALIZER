"""Canonical versioned network event schema shared across sniffer, simulator, and API."""
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class SourceMode(str, Enum):
    LIVE_CAPTURE = "LIVE_CAPTURE"
    SIMULATION = "SIMULATION"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class NetworkEvent(BaseModel):
    """Versioned metadata-only network event contract (no raw sensitive payloads)."""

    schema_version: str = Field(default="1.0", description="Event schema version")
    event_id: str = Field(default_factory=lambda: str(uuid4()), description="Unique event ID")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        description="UTC ISO-8601 timestamp",
    )
    source_mode: SourceMode = Field(default=SourceMode.LIVE_CAPTURE)
    source_ip: str
    destination_ip: str
    source_port: int = Field(default=0, ge=0, le=65535)
    destination_port: int = Field(default=0, ge=0, le=65535)
    protocol: str = Field(default="TCP")
    tcp_flags: List[str] = Field(default_factory=list)
    packet_size: int = Field(default=0, ge=0)
    payload_size: int = Field(default=0, ge=0)
    interface: str = Field(default="unknown")
    anomaly: bool = Field(default=False)
    attack_type: Optional[str] = Field(default=None)
    severity: Severity = Field(default=Severity.LOW)
    detection_source: str = Field(default="BASELINE")
    detection_reasons: List[str] = Field(default_factory=list)

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, v: str) -> str:
        return v.strip().upper()

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def non_empty_ip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("IP address must not be empty")
        return v
