"""Simulator API endpoints for attack simulation control."""
import logging
from typing import Optional
from fastapi import APIRouter, HTTPException, Query, BackgroundTasks
from pydantic import BaseModel, Field

from backend.simulation.engine import (
    simulation_engine, 
    SimulationStatus,
    SimulationScenario,
    ScenarioCategory,
)
from backend.simulation.scenarios import list_scenarios, get_scenario, get_scenarios_by_category
from backend.simulation.safety import SafetyViolationError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/simulator", tags=["simulator"])


class ScenarioResponse(BaseModel):
    """Response model for scenario listing."""
    id: str
    name: str
    category: str
    description: str
    protocol: str
    default_port: int
    threat_type: str
    is_baseline: bool


class StartSimulationRequest(BaseModel):
    """Request model for starting a simulation."""
    scenario_id: str = Field(..., description="Scenario ID to run")
    rate_pps: int = Field(default=20, ge=1, le=100, description="Events per second (1-100)")
    duration_sec: int = Field(default=30, ge=1, le=60, description="Duration in seconds (1-60)")
    target_ip: str = Field(default="192.168.1.100", description="Target IP address")
    target_lat: float = Field(default=40.7128, description="Target latitude")
    target_lon: float = Field(default=-74.0060, description="Target longitude")


class StartSimulationResponse(BaseModel):
    """Response model for simulation start."""
    status: str
    scenario: str
    rate_pps: int
    duration_sec: int
    target_ip: str
    estimated_events: int


class StopSimulationResponse(BaseModel):
    """Response model for simulation stop."""
    status: str
    events_generated: int
    events_published: int
    threats_detected: int
    duration_sec: float


class ResetSimulationResponse(BaseModel):
    """Response model for simulation reset."""
    status: str
    is_running: bool


class SimulationStatusResponse(BaseModel):
    """Response model for simulation status."""
    status: str
    is_running: bool
    scenario: Optional[str] = None
    scenario_name: Optional[str] = None
    elapsed_seconds: float
    config: Optional[dict] = None
    metrics: Optional[dict] = None


class ScenariosResponse(BaseModel):
    """Response model for scenarios listing."""
    scenarios: list[ScenarioResponse]
    by_category: dict[str, list[ScenarioResponse]]


@router.get("/scenarios", response_model=ScenariosResponse)
async def get_scenarios():
    """Get all available simulation scenarios grouped by category."""
    scenarios = []
    for s in list_scenarios():
        scenarios.append(ScenarioResponse(
            id=s.id,
            name=s.name,
            category=s.category.value,
            description=s.description,
            protocol=s.protocol.value,
            default_port=s.default_dst_port,
            threat_type=s.threat_type,
            is_baseline=s.is_baseline,
        ))
    
    by_category = {}
    for cat in ScenarioCategory:
        cat_scenarios = list_scenarios(cat)
        by_category[cat.value] = [
            ScenarioResponse(
                id=s.id,
                name=s.name,
                category=s.category.value,
                description=s.description,
                protocol=s.protocol.value,
                default_port=s.default_dst_port,
                threat_type=s.threat_type,
                is_baseline=s.is_baseline,
            )
            for s in cat_scenarios
        ]
    
    return ScenariosResponse(scenarios=scenarios, by_category=by_category)


@router.post("/start", response_model=StartSimulationResponse)
async def start_simulation(request: StartSimulationRequest):
    """Start a simulation with safety validation."""
    try:
        result = await simulation_engine.start(
            scenario_id=request.scenario_id,
            rate_pps=request.rate_pps,
            duration_sec=request.duration_sec,
            target_ip=request.target_ip,
            target_lat=request.target_lat,
            target_lon=request.target_lon,
        )
        return StartSimulationResponse(**result)
    except SafetyViolationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to start simulation: {e}")
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")


@router.post("/stop", response_model=StopSimulationResponse)
async def stop_simulation():
    """Stop the running simulation."""
    try:
        result = await simulation_engine.stop()
        return StopSimulationResponse(**result)
    except Exception as e:
        logger.error(f"Failed to stop simulation: {e}")
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")


@router.post("/reset", response_model=ResetSimulationResponse)
async def reset_simulation():
    """Reset simulation state."""
    try:
        result = await simulation_engine.reset()
        return ResetSimulationResponse(**result)
    except Exception as e:
        logger.error(f"Failed to reset simulation: {e}")
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")


@router.get("/status", response_model=SimulationStatusResponse)
async def get_simulation_status():
    """Get current simulation status."""
    status = simulation_engine.get_status()
    return SimulationStatusResponse(**status)