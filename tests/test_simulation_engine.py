"""Tests for the in-process simulation engine."""
import asyncio
import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from backend.simulation.engine import simulation_engine, SimulationStatus
from backend.simulation.scenarios import list_scenarios, get_scenario, ScenarioCategory
from backend.simulation.safety import SAFETY_LIMITS, SafetyViolationError


class TestScenarioDefinitions:
    """Test scenario definitions are valid."""
    
    def test_all_scenarios_have_required_fields(self):
        """All scenarios must have required fields."""
        for scenario in list_scenarios():
            assert scenario.id
            assert scenario.name
            assert scenario.category
            assert scenario.description
            assert scenario.protocol
            assert scenario.default_dst_port >= 0
            assert scenario.threat_type
            assert isinstance(scenario.is_baseline, bool)
            assert scenario.anomaly_weight > 0
    
    def test_baseline_scenario_exists(self):
        """Normal baseline scenario must exist."""
        baseline = get_scenario("normal")
        assert baseline is not None
        assert baseline.is_baseline is True
        assert baseline.category == ScenarioCategory.BASELINE
    
    def test_ddos_scenarios_exist(self):
        """DDoS scenarios must exist."""
        ddos = list_scenarios(ScenarioCategory.DDOS)
        assert len(ddos) >= 3  # syn_flood, udp_flood, icmp_flood, http_flood
        ids = {s.id for s in ddos}
        assert "syn_flood" in ids
        assert "udp_flood" in ids
    
    def test_portscan_scenarios_exist(self):
        """Port scan scenarios must exist."""
        scans = list_scenarios(ScenarioCategory.PORT_SCAN)
        assert len(scans) >= 2
        ids = {s.id for s in scans}
        assert "syn_scan" in ids
    
    def test_bruteforce_scenarios_exist(self):
        """Brute force scenarios must exist."""
        bf = list_scenarios(ScenarioCategory.BRUTE_FORCE)
        assert len(bf) >= 2
        ids = {s.id for s in bf}
        assert "ssh_bruteforce" in ids
    
    def test_anomaly_scenarios_exist(self):
        """Anomaly scenarios must exist."""
        anomaly = list_scenarios(ScenarioCategory.ANOMALY)
        assert len(anomaly) >= 2
        ids = {s.id for s in anomaly}
        assert "high_volume" in ids


class TestSafetyLimits:
    """Test safety limit enforcement."""
    
    def test_validate_rate_within_limits(self):
        """Rate validation should pass for valid rates."""
        assert SAFETY_LIMITS.validate_rate(1) == 1
        assert SAFETY_LIMITS.validate_rate(20) == 20
        assert SAFETY_LIMITS.validate_rate(100) == 100
    
    def test_validate_rate_below_minimum(self):
        """Rate validation should fail for rates below minimum."""
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(0)
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(-1)
    
    def test_validate_rate_above_maximum(self):
        """Rate validation should fail for rates above maximum."""
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(101)
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(500)
    
    def test_validate_duration_within_limits(self):
        """Duration validation should pass for valid durations."""
        assert SAFETY_LIMITS.validate_duration(1) == 1
        assert SAFETY_LIMITS.validate_duration(30) == 30
        assert SAFETY_LIMITS.validate_duration(60) == 60
    
    def test_validate_duration_out_of_bounds(self):
        """Duration validation should fail for out of bounds."""
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_duration(0)
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_duration(61)
    
    def test_validate_target_loopback(self):
        """Loopback targets should be allowed."""
        assert SAFETY_LIMITS.validate_target("127.0.0.1") is True
        assert SAFETY_LIMITS.validate_target("localhost") is True
    
    def test_validate_target_rfc1918(self):
        """RFC1918 private addresses should be allowed."""
        assert SAFETY_LIMITS.validate_target("10.0.0.1") is True
        assert SAFETY_LIMITS.validate_target("192.168.1.100") is True
        assert SAFETY_LIMITS.validate_target("172.16.0.1") is True
        assert SAFETY_LIMITS.validate_target("172.31.255.255") is True
    
    def test_validate_target_public_rejected(self):
        """Public IP addresses should be rejected."""
        assert SAFETY_LIMITS.validate_target("8.8.8.8") is False
        assert SAFETY_LIMITS.validate_target("1.1.1.1") is False
        assert SAFETY_LIMITS.validate_target("203.0.113.1") is False
    
    def test_validate_total_events(self):
        """Total events validation."""
        assert SAFETY_LIMITS.validate_total_events(20, 30) == 600
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_total_events(100, 61)  # 6100 > 6000


async def reset_engine():
    """Helper to reset simulation engine."""
    await simulation_engine.reset()


@pytest.mark.asyncio
async def test_get_available_scenarios():
    """Engine should return available scenarios."""
    await reset_engine()
    scenarios = simulation_engine.get_available_scenarios()
    assert len(scenarios) > 0
    for s in scenarios:
        assert "id" in s
        assert "name" in s
        assert "category" in s


@pytest.mark.asyncio
async def test_get_scenarios_by_category():
    """Engine should return scenarios grouped by category."""
    await reset_engine()
    by_cat = simulation_engine.get_scenarios_by_category()
    assert "baseline" in by_cat
    assert "ddos" in by_cat
    assert "portscan" in by_cat
    assert "bruteforce" in by_cat
    assert "anomaly" in by_cat


@pytest.mark.asyncio
async def test_start_simulation_basic():
    """Should be able to start a basic simulation."""
    await reset_engine()
    result = await simulation_engine.start(
        scenario_id="syn_flood",
        rate_pps=10,
        duration_sec=5,
        target_ip="192.168.1.100"
    )
    assert result["status"] == "started"
    assert result["scenario"] == "syn_flood"
    assert result["rate_pps"] == 10
    assert result["duration_sec"] == 5


@pytest.mark.asyncio
async def test_simulation_status_after_start():
    """Status should reflect running simulation."""
    await reset_engine()
    await simulation_engine.start(
        scenario_id="syn_flood",
        rate_pps=10,
        duration_sec=10,
    )
    
    status = simulation_engine.get_status()
    assert status["is_running"] is True
    assert status["status"] == SimulationStatus.RUNNING.value
    assert status["scenario"] == "syn_flood"
    assert status["config"]["rate_pps"] == 10


@pytest.mark.asyncio
async def test_stop_simulation():
    """Should be able to stop a running simulation."""
    await reset_engine()
    await simulation_engine.start(
        scenario_id="syn_flood",
        rate_pps=10,
        duration_sec=30,
    )
    
    result = await simulation_engine.stop()
    assert result["status"] == "stopped"
    assert "events_generated" in result
    assert "duration_sec" in result
    
    status = simulation_engine.get_status()
    assert status["is_running"] is False
    assert status["status"] == SimulationStatus.STOPPED.value


@pytest.mark.asyncio
async def test_reset_simulation():
    """Reset should clear all state."""
    await reset_engine()
    await simulation_engine.start(
        scenario_id="syn_flood",
        rate_pps=10,
        duration_sec=5,
    )
    
    result = await simulation_engine.reset()
    assert result["status"] == "reset"
    assert result["is_running"] is False
    
    status = simulation_engine.get_status()
    assert status["status"] == SimulationStatus.IDLE.value
    assert status["scenario"] is None


@pytest.mark.asyncio
async def test_duplicate_start_prevented():
    """Starting a simulation while one is running should fail."""
    await reset_engine()
    await simulation_engine.start(
        scenario_id="syn_flood",
        rate_pps=10,
        duration_sec=30,
    )
    
    with pytest.raises(SafetyViolationError, match="already running"):
        await simulation_engine.start(
            scenario_id="udp_flood",
            rate_pps=10,
            duration_sec=10,
        )


@pytest.mark.asyncio
async def test_rate_limit_enforced():
    """Rate limit should be enforced by server."""
    await reset_engine()
    with pytest.raises(SafetyViolationError):
        await simulation_engine.start(
            scenario_id="syn_flood",
            rate_pps=101,  # Above max of 100
            duration_sec=10,
        )


@pytest.mark.asyncio
async def test_duration_limit_enforced():
    """Duration limit should be enforced by server."""
    await reset_engine()
    with pytest.raises(SafetyViolationError):
        await simulation_engine.start(
            scenario_id="syn_flood",
            rate_pps=10,
            duration_sec=61,  # Above max of 60
        )


@pytest.mark.asyncio
async def test_public_target_rejected():
    """Public target IPs should be rejected."""
    await reset_engine()
    with pytest.raises(SafetyViolationError, match="not allowed"):
        await simulation_engine.start(
            scenario_id="syn_flood",
            rate_pps=10,
            duration_sec=10,
            target_ip="8.8.8.8",
        )


@pytest.mark.asyncio
async def test_normal_baseline_scenario():
    """Normal baseline scenario should run."""
    await reset_engine()
    result = await simulation_engine.start(
        scenario_id="normal",
        rate_pps=5,
        duration_sec=3,
    )
    assert result["status"] == "started"
    assert result["scenario"] == "normal"
    
    # Wait for completion
    await asyncio.sleep(4)
    
    status = simulation_engine.get_status()
    assert status["metrics"]["events_generated"] > 0


@pytest.mark.asyncio
async def test_portscan_scenario():
    """Port scan scenario should run."""
    await reset_engine()
    result = await simulation_engine.start(
        scenario_id="syn_scan",
        rate_pps=20,
        duration_sec=3,
    )
    assert result["status"] == "started"
    
    await asyncio.sleep(4)
    status = simulation_engine.get_status()
    assert status["metrics"]["events_generated"] > 0


@pytest.mark.asyncio
async def test_bruteforce_scenario():
    """Brute force scenario should run."""
    await reset_engine()
    result = await simulation_engine.start(
        scenario_id="ssh_bruteforce",
        rate_pps=5,
        duration_sec=3,
    )
    assert result["status"] == "started"
    
    await asyncio.sleep(4)
    status = simulation_engine.get_status()
    assert status["metrics"]["events_generated"] > 0


@pytest.mark.asyncio
async def test_events_generated_match_rate_duration():
    """Generated events should approximately match rate * duration."""
    await reset_engine()
    rate = 20
    duration = 3
    await simulation_engine.start(
        scenario_id="syn_flood",
        rate_pps=rate,
        duration_sec=duration,
    )
    
    # Wait for simulation to complete
    await asyncio.sleep(duration + 1)
    
    status = simulation_engine.get_status()
    expected = rate * duration
    actual = status["metrics"]["events_generated"]
    # Allow 20% variance due to timing
    assert actual >= expected * 0.7
    assert actual <= expected * 1.3


@pytest.mark.asyncio
async def test_metrics_tracked():
    """All metrics should be tracked."""
    await reset_engine()
    await simulation_engine.start(
        scenario_id="syn_flood",
        rate_pps=10,
        duration_sec=3,
    )
    await asyncio.sleep(4)
    
    status = simulation_engine.get_status()
    metrics = status["metrics"]
    assert "events_generated" in metrics
    assert "events_published" in metrics
    assert "events_failed" in metrics
    assert "threats_detected" in metrics
    assert metrics["events_generated"] >= 0
    assert metrics["threats_detected"] >= 0


# Synchronous tests
class TestScenarioDefinitions:
    """Test scenario definitions are valid."""
    
    def test_all_scenarios_have_required_fields(self):
        """All scenarios must have required fields."""
        for scenario in list_scenarios():
            assert scenario.id
            assert scenario.name
            assert scenario.category
            assert scenario.description
            assert scenario.protocol
            assert scenario.default_dst_port >= 0
            assert scenario.threat_type
            assert isinstance(scenario.is_baseline, bool)
            assert scenario.anomaly_weight > 0
    
    def test_baseline_scenario_exists(self):
        """Normal baseline scenario must exist."""
        baseline = get_scenario("normal")
        assert baseline is not None
        assert baseline.is_baseline is True
        assert baseline.category == ScenarioCategory.BASELINE
    
    def test_ddos_scenarios_exist(self):
        """DDoS scenarios must exist."""
        ddos = list_scenarios(ScenarioCategory.DDOS)
        assert len(ddos) >= 3
        ids = {s.id for s in ddos}
        assert "syn_flood" in ids
        assert "udp_flood" in ids
    
    def test_portscan_scenarios_exist(self):
        """Port scan scenarios must exist."""
        scans = list_scenarios(ScenarioCategory.PORT_SCAN)
        assert len(scans) >= 2
        ids = {s.id for s in scans}
        assert "syn_scan" in ids
    
    def test_bruteforce_scenarios_exist(self):
        """Brute force scenarios must exist."""
        bf = list_scenarios(ScenarioCategory.BRUTE_FORCE)
        assert len(bf) >= 2
        ids = {s.id for s in bf}
        assert "ssh_bruteforce" in ids
    
    def test_anomaly_scenarios_exist(self):
        """Anomaly scenarios must exist."""
        anomaly = list_scenarios(ScenarioCategory.ANOMALY)
        assert len(anomaly) >= 2
        ids = {s.id for s in anomaly}
        assert "high_volume" in ids


class TestSafetyLimits:
    """Test safety limit enforcement."""
    
    def test_validate_rate_within_limits(self):
        """Rate validation should pass for valid rates."""
        assert SAFETY_LIMITS.validate_rate(1) == 1
        assert SAFETY_LIMITS.validate_rate(20) == 20
        assert SAFETY_LIMITS.validate_rate(100) == 100
    
    def test_validate_rate_below_minimum(self):
        """Rate validation should fail for rates below minimum."""
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(0)
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(-1)
    
    def test_validate_rate_above_maximum(self):
        """Rate validation should fail for rates above maximum."""
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(101)
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_rate(500)
    
    def test_validate_duration_within_limits(self):
        """Duration validation should pass for valid durations."""
        assert SAFETY_LIMITS.validate_duration(1) == 1
        assert SAFETY_LIMITS.validate_duration(30) == 30
        assert SAFETY_LIMITS.validate_duration(60) == 60
    
    def test_validate_duration_out_of_bounds(self):
        """Duration validation should fail for out of bounds."""
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_duration(0)
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_duration(61)
    
    def test_validate_target_loopback(self):
        """Loopback targets should be allowed."""
        assert SAFETY_LIMITS.validate_target("127.0.0.1") is True
        assert SAFETY_LIMITS.validate_target("localhost") is True
    
    def test_validate_target_rfc1918(self):
        """RFC1918 private addresses should be allowed."""
        assert SAFETY_LIMITS.validate_target("10.0.0.1") is True
        assert SAFETY_LIMITS.validate_target("192.168.1.100") is True
        assert SAFETY_LIMITS.validate_target("172.16.0.1") is True
        assert SAFETY_LIMITS.validate_target("172.31.255.255") is True
    
    def test_validate_target_public_rejected(self):
        """Public IP addresses should be rejected."""
        assert SAFETY_LIMITS.validate_target("8.8.8.8") is False
        assert SAFETY_LIMITS.validate_target("1.1.1.1") is False
        assert SAFETY_LIMITS.validate_target("203.0.113.1") is False
    
    def test_validate_total_events(self):
        """Total events validation."""
        assert SAFETY_LIMITS.validate_total_events(20, 30) == 600
        with pytest.raises(SafetyViolationError):
            SAFETY_LIMITS.validate_total_events(100, 61)  # 6100 > 6000