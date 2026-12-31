"""Main FastAPI application for Cyber Threat Visualizer."""
import asyncio
import logging
import time
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

from backend.config import settings
from backend.utils.redis_client import redis_manager
from backend.api.routes import router
from backend.api.websocket import ws_manager
from backend.api.simulation import router as simulation_router
from backend.api.simulator_routes import router as simulator_router
from backend.api.interfaces import router as interfaces_router
from backend.simulation.engine import simulation_engine
from backend.ml.model import detection_service
from backend.sniffer.geoip_cache import geoip_cache

# Configure logging
logging.basicConfig(
    level=getattr(logging, settings.log_level),
    format=settings.log_format
)

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager."""
    # Startup
    logger.info("Starting Cyber Threat Visualizer API...")
    
    # Store start time
    settings._start_time = time.time()
    
    # Initialize Redis
    await redis_manager.connect()
    logger.info("Redis connected")
    
    # Initialize ML detection service
    await detection_service.initialize()
    logger.info("ML detection service initialized")
    
    # Initialize GeoIP cache
    logger.info("GeoIP cache initialized")
    
    # Hook up ML detector to listen for raw features
    async def ml_feature_handler(message: dict):
        # Ignore messages that are already threats, synthetic baseline, or in-process simulation events
        if message.get("anomaly") or "threat_type" in message or message.get("is_baseline"):
            return
        if message.get("source_mode") in ("SYNTHETIC", "SIMULATION"):
            return
            
        if "src_ip" in message and "dst_ip" in message:
            try:
                # Process features through ML model
                result = await detection_service.process_features(message)
                
                # If anomalous, publish to threats channel and stream
                if result.get("anomaly"):
                    import json
                    # Publish to pub/sub for real-time WebSocket clients
                    await redis_manager.publish_json(settings.channel_threats, result)
                    # Add to stream for historical queries
                    await redis_manager.xadd(settings.channel_threats, {"data": json.dumps(result)})
            except Exception as e:
                logger.error(f"ML Processing error: {e}")
                
    await redis_manager.subscribe(settings.channel_features, ml_feature_handler)
    logger.info("ML detection pipeline connected to Redis")
    
    # Start WebSocket manager
    await ws_manager.start_redis_listener()
    logger.info("WebSocket manager started")
    
    logger.info("Cyber Threat Visualizer API started successfully")
    
    yield
    
    # Shutdown
    logger.info("Shutting down Cyber Threat Visualizer API...")
    
    # Stop simulator cleanly on shutdown
    await simulation_engine.reset()

    # Stop WebSocket manager
    await ws_manager.stop()
    logger.info("WebSocket manager stopped")
    
    # Shutdown detection service
    await detection_service.shutdown()
    logger.info("Detection service stopped")
    
    # Disconnect Redis
    await redis_manager.disconnect()
    logger.info("Redis disconnected")
    
    logger.info("Shutdown complete")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    
    app = FastAPI(
        title="Cyber Threat Visualizer API",
        description="Real-time network threat detection and visualization API",
        version="2.0.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc"
    )
    
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.api_cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # Include API routes
    app.include_router(router, prefix="/api/v1")
    app.include_router(simulation_router, prefix="/api/v1")
    app.include_router(simulator_router, prefix="/api/v1")
    app.include_router(interfaces_router, prefix="/api/v1")
    
    # WebSocket endpoint
    @app.websocket("/ws/live")
    async def websocket_endpoint(websocket: WebSocket):
        client_id = f"client_{int(time.time() * 1000)}"
        
        # Accept connection
        connection = await ws_manager.connect(websocket, client_id)
        
        try:
            # Send welcome message
            await websocket.send_json({
                "type": "welcome",
                "data": {
                    "client_id": client_id,
                    "message": "Connected to Cyber Threat Visualizer",
                    "timestamp": time.time()
                },
                "timestamp": time.time()
            })
            
            # Keep connection alive and handle incoming messages
            while True:
                try:
                    data = await websocket.receive_json()
                    
                    # Handle client messages
                    msg_type = data.get("type")
                    
                    if msg_type == "ping":
                        await websocket.send_json({
                            "type": "pong",
                            "timestamp": time.time()
                        })
                    elif msg_type == "subscribe":
                        channel = data.get("channel")
                        if channel:
                            await ws_manager.subscribe(connection.client_id, channel)
                            await websocket.send_json({
                                "type": "subscribed",
                                "data": {"channel": channel},
                                "timestamp": time.time()
                            })
                    elif msg_type == "unsubscribe":
                        channel = data.get("channel")
                        if channel:
                            await ws_manager.unsubscribe(connection.client_id, channel)
                            await websocket.send_json({
                                "type": "unsubscribed",
                                "data": {"channel": channel},
                                "timestamp": time.time()
                            })
                    elif msg_type == "get_stats":
                        stats = ws_manager.get_stats()
                        await websocket.send_json({
                            "type": "stats",
                            "data": stats,
                            "timestamp": time.time()
                        })
                        
                except WebSocketDisconnect:
                    await ws_manager.disconnect(connection.client_id)
                    break
                except Exception as e:
                    logger.error(f"WebSocket error: {e}")
                    break
                    
        except WebSocketDisconnect:
            await ws_manager.disconnect(connection.client_id)
        except Exception as e:
            logger.error(f"WebSocket error: {e}")
        finally:
            await ws_manager.disconnect(connection.client_id)
    
    @app.get("/")
    async def root():
        return {
            "name": "Cyber Threat Visualizer API",
            "version": "2.0.0",
            "status": "running",
            "docs": "/docs",
            "websocket": "/ws/live"
        }
    
    @app.get("/v1/models")
    async def get_models_status():
        """Return real runtime metadata for loaded ML models."""
        from pathlib import Path
        from backend.ml.model import ONNX_AVAILABLE, LIGHTGBM_AVAILABLE, FEATURE_COLUMNS

        model_path = Path("ml/models/anomaly_detector.pkl")
        detector = detection_service.detector
        is_fitted = bool(detector and detector.is_fitted)
        stats = detector.get_stats() if detector else {}
        raw_threshold = stats.get("threshold")
        threshold = float(raw_threshold) if raw_threshold is not None else None

        return {
            "status": "ready" if is_fitted else "unfitted",
            "models": [
                {
                    "name": "anomaly_detector",
                    "role": "unsupervised_anomaly_detection",
                    "algorithm": stats.get("model_type", "IsolationForest"),
                    "version": "1.0.0",
                    "loaded": is_fitted,
                    "trained": is_fitted,
                    "model_path": str(model_path),
                    "model_path_exists": model_path.exists(),
                    "feature_count": stats.get("feature_count", len(FEATURE_COLUMNS)),
                    "n_estimators": stats.get("n_estimators", 0),
                    "contamination": stats.get("contamination"),
                    "threshold": threshold,
                    "onnx_export_available": ONNX_AVAILABLE,
                    "supervised_classifier_fallback": None if LIGHTGBM_AVAILABLE else "RandomForestClassifier",
                    "lightgbm_available": LIGHTGBM_AVAILABLE,
                }
            ],
        }

    @app.get("/health")
    async def health_check():
        redis_ok = await redis_manager.ping()
        model_ok = bool(detection_service.detector and detection_service.detector.is_fitted)
        overall = "healthy" if redis_ok else "degraded"
        return {
            "status": overall,
            "timestamp": time.time(),
            "version": "2.0.0",
            "dependencies": {
                "redis": "ok" if redis_ok else "unavailable",
                "ml_model": "loaded" if model_ok else "unfitted",
                "websocket_clients": ws_manager.get_connection_count(),
            },
        }
    
    return app


# Create the app instance
app = create_app()


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "backend.api.main:app",
        host="127.0.0.1",
        port=8000,
        reload=False,
        log_level="info"
    )