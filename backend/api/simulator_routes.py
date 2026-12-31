"""Simulator API routes - new in-process simulation engine endpoints."""
import logging
from typing import Optional
from fastapi import APIRouter, HTTPException

from backend.simulation.engine import (
    simulation_engine,
    SimulationStatus,
)
from backend.simulation.scenarios import ScenarioCategory, get_scenarios_by_category
from backend.simulation.safety import SafetyViolationError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/simulator", tags=["simulator"])


@router.get("/scenarios")
async def get_scenarios():
    """Get all available simulation scenarios grouped by category."""
    by_category = get_scenarios_by_category()
    
    result = {}
    for cat, scenarios in by_category.items():
        cat_key = cat.value if hasattr(cat, "value") else str(cat)
        result[cat_key] = [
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
            for s in scenarios
        ]
    
    return {
        "scenarios": [s for cat_scenarios in result.values() for s in cat_scenarios],
        "by_category": result,
    }


@router.post("/start")
async def start_simulation(request: dict):
    """Start a simulation with safety validation."""
    try:
        result = await simulation_engine.start(
            scenario_id=request.get("scenario_id", "syn_flood"),
            rate_pps=request.get("rate_pps", 20),
            duration_sec=request.get("duration_sec", 30),
            target_ip=request.get("target_ip", "192.168.1.100"),
            target_lat=request.get("target_lat", 40.7128),
            target_lon=request.get("target_lon", -74.0060),
        )
        return result
    except SafetyViolationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to start simulation: {e}")
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")


@router.post("/stop")
async def stop_simulation():
    """Stop the running simulation."""
    try:
        result = await simulation_engine.stop()
        return result
    except Exception as e:
        logger.error(f"Failed to stop simulation: {e}")
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")


@router.post("/reset")
async def reset_simulation():
    """Reset simulation state."""
    try:
        result = await simulation_engine.reset()
        return result
    except Exception as e:
        logger.error(f"Failed to reset simulation: {e}")
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")


@router.get("/status")
async def get_simulation_status():
    """Get current simulation status."""
    return simulation_engine.get_status()