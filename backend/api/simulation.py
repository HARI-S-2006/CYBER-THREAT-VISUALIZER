import asyncio
import logging
import subprocess
import sys
import os
from typing import Optional, Dict
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/simulation", tags=["simulation"])

class SimulationStart(BaseModel):
    attack_category: str = "ddos" # ddos, portscan, bruteforce
    attack_type: str
    target: str = "127.0.0.1"
    rate: int = 10
    duration: int = 30
    mode: str = "SYNTHETIC"

active_simulations: Dict[str, subprocess.Popen] = {}

@router.post("/start")
async def start_simulation(params: SimulationStart):
    # Stop existing if running
    await stop_simulation()
    
    script_name = "mock_ddos_redis.py" # Fallback
    
    if params.mode == "SYNTHETIC":
        script_name = "mock_ddos_redis.py"
        cmd_args = ["--type", params.attack_type, "--rate", str(params.rate), "--duration", str(params.duration)]
    else:
        if params.attack_category == "ddos":
            script_name = "simulate_ddos.py"
            cmd_args = ["--target", params.target, "--rate", str(params.rate), "--duration", str(params.duration), "--type", params.attack_type]
        elif params.attack_category == "portscan":
            script_name = "simulate_portscan.py"
            cmd_args = ["--target", params.target, "--rate", str(params.rate), "--type", params.attack_type]
        elif params.attack_category == "bruteforce":
            script_name = "simulate_bruteforce.py"
            cmd_args = ["--target", params.target, "--rate", str(params.rate), "--attempts", str(params.duration * params.rate), "--service", params.attack_type]
        else:
            # Fallback
            script_name = "mock_ddos_redis.py"
            cmd_args = ["--type", params.attack_type, "--rate", str(params.rate), "--duration", str(params.duration)]
    
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", script_name))
    if not os.path.exists(script_path):
        raise HTTPException(status_code=404, detail=f"Simulation script not found: {script_name}")
    
    cmd = [sys.executable, script_path] + cmd_args
    env = {**os.environ, "PYTHONPATH": project_root}
    
    try:
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            creationflags=creationflags
        )
        active_simulations["current"] = process
        
        return {"status": "started", "pid": process.pid, "params": params.model_dump()}
    except Exception as e:
        import traceback
        err = traceback.format_exc()
        logger.error(f"Failed to start simulation: {err}")
        raise HTTPException(status_code=500, detail=f"{type(e).__name__}: {str(e)}\n{err}")

@router.post("/stop")
async def stop_simulation():
    process = active_simulations.get("current")
    if process and process.poll() is None:
        try:
            process.terminate()
            process.wait(timeout=2)
        except Exception:
            pass
    active_simulations.pop("current", None)
    return {"status": "stopped"}

@router.get("/status")
async def get_simulation_status():
    process = active_simulations.get("current")
    is_running = process is not None and process.poll() is None
    return {"is_running": is_running}
