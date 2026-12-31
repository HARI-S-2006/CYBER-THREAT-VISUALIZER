"""Tests for the simulator API endpoints."""
import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from fastapi.testclient import TestClient
from backend.api.main import app

client = TestClient(app)


class TestSimulatorAPI:
    """Test simulator REST API endpoints."""
    
    def test_get_scenarios(self):
        """GET /api/v1/simulator/scenarios should return all scenarios."""
        response = client.get("/api/v1/simulator/scenarios")
        assert response.status_code == 200
        data = response.json()
        assert "scenarios" in data
        assert "by_category" in data
        assert len(data["scenarios"]) > 0
        # Check structure
        for s in data["scenarios"]:
            assert "id" in s
            assert "name" in s
            assert "category" in s
    
    def test_get_scenarios_by_category(self):
        """Scenarios should be grouped by category."""
        response = client.get("/api/v1/simulator/scenarios")
        data = response.json()
        by_cat = data["by_category"]
        assert "baseline" in by_cat
        assert "ddos" in by_cat
        assert "portscan" in by_cat
        assert "bruteforce" in by_cat
        assert "anomaly" in by_cat
    
    def test_start_simulation_valid(self):
        """POST /api/v1/simulator/start with valid params should succeed."""
        response = client.post("/api/v1/simulator/start", json={
            "scenario_id": "syn_flood",
            "rate_pps": 10,
            "duration_sec": 5,
            "target_ip": "192.168.1.100"
        })
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "started"
        assert data["scenario"] == "syn_flood"
        assert data["rate_pps"] == 10
    
    def test_start_simulation_rate_limit(self):
        """Rate limit should be enforced (max 100 pps)."""
        response = client.post("/api/v1/simulator/start", json={
            "scenario_id": "syn_flood",
            "rate_pps": 101,  # Over limit
            "duration_sec": 5,
        })
        assert response.status_code == 400
        assert "100" in response.json()["detail"] or "maximum" in response.json()["detail"].lower()
    
    def test_start_simulation_duration_limit(self):
        """Duration limit should be enforced (max 60s)."""
        response = client.post("/api/v1/simulator/start", json={
            "scenario_id": "syn_flood",
            "rate_pps": 10,
            "duration_sec": 61,  # Over limit
        })
        assert response.status_code == 400
        assert "60" in response.json()["detail"] or "maximum" in response.json()["detail"].lower()
    
    def test_start_simulation_public_target_rejected(self):
        """Public target IPs should be rejected."""
        response = client.post("/api/v1/simulator/start", json={
            "scenario_id": "syn_flood",
            "rate_pps": 10,
            "duration_sec": 5,
            "target_ip": "8.8.8.8"
        })
        assert response.status_code == 400
        assert "not allowed" in response.json()["detail"].lower() or "loopback" in response.json()["detail"].lower()
    
    def test_start_simulation_unknown_scenario(self):
        """Unknown scenario should return 400."""
        response = client.post("/api/v1/simulator/start", json={
            "scenario_id": "nonexistent_scenario",
            "rate_pps": 10,
            "duration_sec": 5,
        })
        assert response.status_code == 400
    
    def test_stop_simulation(self):
        """POST /api/v1/simulator/stop should stop simulation."""
        # First start a simulation
        client.post("/api/v1/simulator/start", json={
            "scenario_id": "syn_flood",
            "rate_pps": 10,
            "duration_sec": 30,
        })
        
        # Then stop it
        response = client.post("/api/v1/simulator/stop")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "stopped"
    
    def test_reset_simulation(self):
        """POST /api/v1/simulator/reset should reset state."""
        response = client.post("/api/v1/simulator/reset")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "reset"
        assert data["is_running"] is False
    
    def test_get_status(self):
        """GET /api/v1/simulator/status should return current status."""
        response = client.get("/api/v1/simulator/status")
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "is_running" in data
        assert "elapsed_seconds" in data


class TestInterfacesAPI:
    """Test network interfaces API endpoints."""
    
    def test_get_interfaces(self):
        """GET /api/v1/interfaces should return available interfaces."""
        response = client.get("/api/v1/interfaces")
        assert response.status_code == 200
        data = response.json()
        assert "interfaces" in data
        assert isinstance(data["interfaces"], list)
    
    def test_select_interface_invalid(self):
        """Selecting invalid interface should return 404."""
        response = client.post("/api/v1/interfaces/select", json={
            "interface": "nonexistent_interface",
            "bpf_filter": "ip"
        })
        assert response.status_code == 404
    
    def test_capture_status(self):
        """GET /api/v1/interfaces/capture/status should return status."""
        response = client.get("/api/v1/interfaces/capture/status")
        assert response.status_code == 200
        data = response.json()
        assert "running" in data
        assert "packets_captured" in data


class TestExistingEndpoints:
    """Test that existing endpoints still work."""
    
    def test_health(self):
        """GET /health should work."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
    
    def test_v1_models(self):
        """GET /v1/models should work."""
        response = client.get("/v1/models")
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "models" in data
    
    def test_api_v1_stats(self):
        """GET /api/v1/stats should work."""
        response = client.get("/api/v1/stats")
        assert response.status_code == 200
        data = response.json()
        assert "timestamp" in data
    
    def test_api_v1_system_status(self):
        """GET /api/v1/system-status should work."""
        response = client.get("/api/v1/system-status")
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "dependencies" in data


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])