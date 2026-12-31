"""Network interface management API endpoints."""
import logging
from typing import Optional, List
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from backend.config import settings
from backend.sniffer.packet_sniffer import PacketSniffer

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/interfaces", tags=["interfaces"])


class InterfaceInfo(BaseModel):
    """Network interface information."""
    name: str
    description: str
    ip: str
    is_loopback: bool
    is_up: bool
    mac: Optional[str] = None


class InterfacesResponse(BaseModel):
    """Response for interface listing."""
    interfaces: List[InterfaceInfo]
    selected: Optional[str] = None


class SelectInterfaceRequest(BaseModel):
    """Request to select capture interface."""
    interface: str = Field(..., description="Interface name to capture on")
    bpf_filter: str = Field(default="ip", description="BPF filter for capture")


class SelectInterfaceResponse(BaseModel):
    """Response for interface selection."""
    status: str
    interface: str
    bpf_filter: str


class CaptureStatusResponse(BaseModel):
    """Response for capture status."""
    running: bool
    interface: Optional[str] = None
    bpf_filter: Optional[str] = None
    packets_captured: int = 0
    features_extracted: int = 0
    errors: int = 0
    uptime_seconds: float = 0


# Global capture state
_capture_state = {
    "running": False,
    "interface": None,
    "bpf_filter": "ip",
    "sniffer": None,
    "start_time": 0,
    "stats": {
        "packets_captured": 0,
        "features_extracted": 0,
        "errors": 0,
    }
}


@router.get("", response_model=InterfacesResponse)
async def list_interfaces():
    """List available network interfaces for packet capture."""
    try:
        from scapy.all import conf
        interfaces = []
        
        for iface in conf.ifaces.values():
            ip = getattr(iface, "ip", "") or "no-ip"
            desc = getattr(iface, "description", "") or getattr(iface, "name", "")
            mac = getattr(iface, "mac", None)
            is_loopback = ip == "127.0.0.1" or getattr(iface, "name", "").startswith("lo")
            
            interfaces.append(InterfaceInfo(
                name=iface.name,
                description=desc,
                ip=ip,
                is_loopback=is_loopback,
                is_up=getattr(iface, "flags", 0) & 1 == 1,  # IFF_UP
                mac=mac,
            ))
        
        return InterfacesResponse(
            interfaces=interfaces,
            selected=_capture_state["interface"],
        )
    except Exception as e:
        logger.error(f"Failed to list interfaces: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to list interfaces: {str(e)}")


@router.post("/select", response_model=SelectInterfaceResponse)
async def select_interface(request: SelectInterfaceRequest):
    """Select network interface for live capture."""
    # Validate interface exists
    from scapy.all import conf
    iface_names = [iface.name for iface in conf.ifaces.values()]
    
    if request.interface not in iface_names:
        raise HTTPException(
            status_code=404, 
            detail=f"Interface '{request.interface}' not found. Available: {', '.join(iface_names)}"
        )
    
    # Stop existing capture if running
    if _capture_state["running"]:
        await stop_capture()
    
    _capture_state["interface"] = request.interface
    _capture_state["bpf_filter"] = request.bpf_filter
    
    return SelectInterfaceResponse(
        status="selected",
        interface=request.interface,
        bpf_filter=request.bpf_filter,
    )


@router.post("/capture/start")
async def start_capture(fallback: bool = Query(False, description="Use fallback/simulation mode")):
    """Start live packet capture on selected interface."""
    if _capture_state["running"]:
        raise HTTPException(status_code=400, detail="Capture already running")
    
    if not _capture_state["interface"]:
        raise HTTPException(status_code=400, detail="No interface selected. Call /api/v1/interfaces/select first.")
    
    try:
        from backend.sniffer.packet_sniffer import PacketSniffer
        from backend.utils.redis_client import redis_manager
        import time
        
        sniffer = PacketSniffer(
            interface=_capture_state["interface"],
            bpf_filter=_capture_state["bpf_filter"],
            fallback=fallback,
        )
        
        await sniffer.start()
        
        _capture_state["running"] = True
        _capture_state["sniffer"] = sniffer
        _capture_state["start_time"] = time.time()
        _capture_state["stats"] = {"packets_captured": 0, "features_extracted": 0, "errors": 0}
        
        return {
            "status": "started",
            "interface": _capture_state["interface"],
            "bpf_filter": _capture_state["bpf_filter"],
            "fallback": fallback,
        }
    except Exception as e:
        logger.error(f"Failed to start capture: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to start capture: {str(e)}")


@router.post("/capture/stop")
async def stop_capture():
    """Stop live packet capture."""
    if not _capture_state["running"]:
        return {"status": "not_running"}
    
    try:
        sniffer = _capture_state["sniffer"]
        if sniffer:
            await sniffer.stop()
        
        _capture_state["running"] = False
        _capture_state["sniffer"] = None
        
        return {"status": "stopped"}
    except Exception as e:
        logger.error(f"Failed to stop capture: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to stop capture: {str(e)}")


@router.get("/capture/status", response_model=CaptureStatusResponse)
async def get_capture_status():
    """Get current capture status."""
    stats = _capture_state["stats"]
    if _capture_state["sniffer"] and hasattr(_capture_state["sniffer"], "processor"):
        stats["packets_captured"] = _capture_state["sniffer"].processor.packet_count
        stats["features_extracted"] = _capture_state["sniffer"].processor.feature_count
    
    uptime = 0
    if _capture_state["start_time"]:
        import time
        uptime = time.time() - _capture_state["start_time"]
    
    return CaptureStatusResponse(
        running=_capture_state["running"],
        interface=_capture_state["interface"],
        bpf_filter=_capture_state["bpf_filter"],
        packets_captured=stats["packets_captured"],
        features_extracted=stats["features_extracted"],
        errors=stats["errors"],
        uptime_seconds=round(uptime, 1),
    )


@router.post("/capture/reset")
async def reset_capture():
    """Reset capture state."""
    await stop_capture()
    _capture_state["interface"] = None
    _capture_state["bpf_filter"] = "ip"
    _capture_state["stats"] = {"packets_captured": 0, "features_extracted": 0, "errors": 0}
    return {"status": "reset"}