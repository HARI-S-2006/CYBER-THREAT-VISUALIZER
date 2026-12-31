#!/usr/bin/env python3
"""Tests for the isolated in-process Attack Simulation Lab and interfaces API."""
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.api.main import app  # noqa: E402


def test_simulator_scenarios_and_limits():
    with TestClient(app) as client:
        r = client.get("/api/v1/simulator/scenarios")
        assert r.status_code == 200
        body = r.json()
        ids = {s["id"] for s in body["scenarios"]}
        assert ids == {"normal_baseline", "syn_flood", "port_scan", "udp_anomaly", "high_volume"}
        assert body["limits"]["default_rate"] == 20
        assert body["limits"]["max_rate"] == 100
        assert body["limits"]["max_duration"] == 60


def test_simulator_validation_and_duplicate_start_guard():
    with TestClient(app) as client:
        assert client.post("/api/v1/simulator/start", json={"scenario": "syn_flood", "rate": 101, "duration": 10}).status_code == 422
        assert client.post("/api/v1/simulator/start", json={"scenario": "syn_flood", "rate": 10, "duration": 61}).status_code == 422
        assert client.post("/api/v1/simulator/start", json={"scenario": "bogus", "rate": 10, "duration": 10}).status_code == 400

        s1 = client.post("/api/v1/simulator/start", json={"scenario": "syn_flood", "rate": 20, "duration": 10})
        assert s1.status_code == 200
        assert s1.json()["running"] is True
        assert s1.json()["source_mode"] == "SIMULATION"

        # Duplicate start must return 409 Conflict
        s2 = client.post("/api/v1/simulator/start", json={"scenario": "port_scan", "rate": 20, "duration": 10})
        assert s2.status_code == 409

        time.sleep(0.35)
        st = client.get("/api/v1/simulator/status").json()
        assert st["generated_events"] > 0
        assert st["processed_events"] > 0
        assert st["threats_detected"] > 0
        assert st["last_detection"]["detection_reasons"]

        stopped = client.post("/api/v1/simulator/stop").json()
        assert stopped["running"] is False

        reset = client.post("/api/v1/simulator/reset").json()
        assert reset["running"] is False
        assert reset["generated_events"] == 0
        assert reset["threats_detected"] == 0


def test_simulator_normal_baseline_emits_zero_threats():
    with TestClient(app) as client:
        client.post("/api/v1/simulator/reset")
        r = client.post("/api/v1/simulator/start", json={"scenario": "normal_baseline", "rate": 20, "duration": 5})
        assert r.status_code == 200
        time.sleep(0.35)
        st = client.get("/api/v1/simulator/status").json()
        assert st["generated_events"] > 0
        assert st["threats_detected"] == 0
        client.post("/api/v1/simulator/reset")


def test_interfaces_api():
    with TestClient(app) as client:
        r = client.get("/api/v1/interfaces")
        assert r.status_code == 200
        body = r.json()
        assert isinstance(body["interfaces"], list)
        assert body["count"] == len(body["interfaces"])
