#!/usr/bin/env python3
"""API, simulation safety, and sniffer CLI tests."""
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.api.main import app  # noqa: E402
from backend.api.simulation import _is_safe_lab_target  # noqa: E402


def test_safe_lab_target_validation():
    assert _is_safe_lab_target("127.0.0.1") is True
    assert _is_safe_lab_target("localhost") is True
    assert _is_safe_lab_target("192.168.1.100") is True
    assert _is_safe_lab_target("10.0.0.5") is True
    assert _is_safe_lab_target("8.8.8.8") is False
    assert _is_safe_lab_target("example.com") is False


def test_simulation_rejects_external_target_and_excess_rate():
    client = TestClient(app)
    r_ext = client.post(
        "/api/v1/simulation/start",
        json={
            "attack_category": "ddos",
            "attack_type": "syn",
            "target": "8.8.8.8",
            "rate": 10,
            "duration": 5,
            "mode": "REAL LOCAL",
        },
    )
    assert r_ext.status_code == 400

    r_rate = client.post(
        "/api/v1/simulation/start",
        json={
            "attack_category": "ddos",
            "attack_type": "syn",
            "rate": 9999,
            "duration": 5,
            "mode": "SYNTHETIC",
        },
    )
    assert r_rate.status_code == 422

    r_dur = client.post(
        "/api/v1/simulation/start",
        json={
            "attack_category": "ddos",
            "attack_type": "syn",
            "rate": 10,
            "duration": 999,
            "mode": "SYNTHETIC",
        },
    )
    assert r_dur.status_code == 422


def test_health_and_status_routes_structure():
    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        body = h.json()
        assert body["status"] in ("healthy", "degraded")
        assert "dependencies" in body
        assert "redis" in body["dependencies"]
        assert "ml_model" in body["dependencies"]

        s = client.get("/api/v1/system-status")
        assert s.status_code == 200
        sbody = s.json()
        assert "dependencies" in sbody
        assert "simulation" in sbody["dependencies"]

        ev = client.get("/api/v1/events?limit=5")
        assert ev.status_code == 200
        assert isinstance(ev.json(), list)

        th = client.get("/api/v1/threats?limit=5")
        assert th.status_code == 200
        assert isinstance(th.json(), list)

        bad = client.get("/api/v1/threats/stats?time_window=99d")
        assert bad.status_code == 422

        rst = client.post("/api/v1/simulation/reset")
        assert rst.status_code == 200
        assert rst.json()["status"] == "reset"

        docs = client.get("/docs")
        assert docs.status_code == 200

        openapi = client.get("/openapi.json")
        assert openapi.status_code == 200
        assert "/v1/models" in openapi.json()["paths"]

        models = client.get("/v1/models")
        assert models.status_code == 200
        mbody = models.json()
        assert mbody["status"] == "ready"
        m0 = mbody["models"][0]
        assert m0["algorithm"] == "IsolationForest"
        assert m0["loaded"] is True
        assert m0["model_path_exists"] is True
        assert isinstance(m0["onnx_export_available"], bool)


def test_network_event_schema_validation():
    import pytest
    from backend.models.network_event import NetworkEvent, Severity, SourceMode, Protocol

    ev = NetworkEvent(
        source_mode=SourceMode.SIMULATION,
        source_ip="127.0.0.1",
        destination_ip="192.168.1.100",
        source_port=50000,
        destination_port=80,
        protocol=Protocol.TCP,
        tcp_flags=["SYN"],
        packet_size=64,
        anomaly=True,
        attack_type="SYN_FLOOD",
        severity=Severity.HIGH,
    )
    assert ev.schema_version == "1.0"
    assert ev.protocol == "TCP"
    assert ev.timestamp.endswith("Z")

    with pytest.raises(Exception):
        NetworkEvent(source_ip="", destination_ip="127.0.0.1", destination_port=99999)


def test_sniffer_list_interfaces_cli():
    proc = subprocess.run(
        [sys.executable, "-m", "backend.sniffer.packet_sniffer", "--list-interfaces"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "Available network interfaces:" in proc.stdout
