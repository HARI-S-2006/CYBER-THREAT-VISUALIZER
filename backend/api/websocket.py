"""WebSocket manager for real-time data streaming."""
import asyncio
import json
import logging
import time
from typing import Dict, Optional, Set
from dataclasses import dataclass, field

from fastapi import WebSocket, WebSocketDisconnect

from backend.utils.redis_client import redis_manager
from backend.config import settings

logger = logging.getLogger(__name__)


@dataclass
class Connection:
    """Represents a WebSocket connection."""
    websocket: WebSocket
    client_id: str
    connected_at: float = field(default_factory=time.time)
    subscriptions: Set[str] = field(default_factory=set)
    last_ping: float = field(default_factory=time.time)
    # Bounded queue for backpressure
    _send_queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=1000))
    _send_task: Optional[asyncio.Task] = None


class WebSocketManager:
    """Manages WebSocket connections and message broadcasting."""
    
    def __init__(self):
        self.connections: Dict[str, Connection] = {}
        self._redis_listener_task: Optional[asyncio.Task] = None
        self._running = False
    
    async def connect(self, websocket: WebSocket, client_id: str) -> Connection:
        """Accept a new WebSocket connection."""
        await websocket.accept()
        
        connection = Connection(
            websocket=websocket,
            client_id=client_id
        )
        self.connections[client_id] = connection
        
        # Start send task for this connection
        connection._send_task = asyncio.create_task(self._send_loop(connection))
        
        # Subscribe to default channels
        await self.subscribe(client_id, "packets")
        await self.subscribe(client_id, "threats")
        await self.subscribe(client_id, "stats")
        
        logger.info(f"Client {client_id} connected. Total connections: {len(self.connections)}")
        return connection
    
    async def _send_loop(self, connection: Connection) -> None:
        """Process send queue with backpressure handling."""
        try:
            while True:
                try:
                    # Wait for message with timeout to allow checking connection state
                    message = await asyncio.wait_for(
                        connection._send_queue.get(),
                        timeout=1.0
                    )
                    
                    # Check if connection is still alive
                    if connection.client_id not in self.connections:
                        break
                    
                    await connection.websocket.send_json(message)
                except asyncio.TimeoutError:
                    # Check if connection still exists
                    if connection.client_id not in self.connections:
                        break
                    continue
                except Exception as e:
                    logger.error(f"Send error for {connection.client_id}: {e}")
                    break
        except asyncio.CancelledError:
            pass
        finally:
            # Clean up
            connection._send_task = None
    
    async def disconnect(self, client_id: str) -> None:
        """Disconnect a client."""
        if client_id in self.connections:
            conn = self.connections.pop(client_id)
            # Cancel send task
            if conn._send_task:
                conn._send_task.cancel()
                try:
                    await conn._send_task
                except asyncio.CancelledError:
                    pass
            # Close websocket
            try:
                await conn.websocket.close()
            except Exception:
                pass
            logger.info(f"Client {client_id} disconnected. Total connections: {len(self.connections)}")
    
    async def subscribe(self, client_id: str, channel: str) -> bool:
        """Subscribe a client to a channel."""
        if client_id not in self.connections:
            return False
        
        conn = self.connections[client_id]
        conn.subscriptions.add(channel)
        
        if not self._running:
            await self.start_redis_listener()
        
        return True
    
    async def unsubscribe(self, client_id: str, channel: str) -> bool:
        """Unsubscribe a client from a channel."""
        if client_id not in self.connections:
            return False
        
        self.connections[client_id].subscriptions.discard(channel)
        return True
    
    async def send_personal(self, client_id: str, message: dict) -> bool:
        """Send a message to a specific client (uses queue for backpressure)."""
        if client_id not in self.connections:
            return False
        
        conn = self.connections[client_id]
        try:
            # Try to put in queue without blocking
            conn._send_queue.put_nowait(message)
            return True
        except asyncio.QueueFull:
            logger.warning(f"Send queue full for {client_id}, dropping message")
            return False
        except Exception as e:
            logger.error(f"Error queuing message for {client_id}: {e}")
            await self.disconnect(client_id)
            return False
    
    async def broadcast(self, channel: str, message: dict, exclude: Optional[str] = None) -> int:
        """Broadcast a message to all clients subscribed to a channel (uses queues)."""
        count = 0
        for client_id, conn in list(self.connections.items()):
            if client_id == exclude:
                continue
            if channel in conn.subscriptions:
                try:
                    conn._send_queue.put_nowait(message)
                    count += 1
                except asyncio.QueueFull:
                    logger.warning(f"Broadcast queue full for {client_id}, dropping message")
                except Exception as e:
                    logger.error(f"Broadcast error to {client_id}: {e}")
        return count
    
    async def broadcast_all(self, message: dict) -> int:
        """Broadcast to all connected clients."""
        count = 0
        for client_id, conn in list(self.connections.items()):
            try:
                await conn.websocket.send_json(message)
                count += 1
            except Exception as e:
                logger.error(f"Broadcast error to {client_id}: {e}")
        return count
    
    async def _redis_message_handler(self, message: dict) -> None:
        """Handle messages from Redis pub/sub."""
        await self._handle_redis_message(message)
    
    async def start_redis_listener(self) -> None:
        """Start listening to Redis pub/sub."""
        if self._running:
            return
        
        self._running = True
        self._redis_listener_task = asyncio.create_task(self._listen_redis())
        logger.info("WebSocket Redis listener started")
    
    async def _listen_redis(self) -> None:
        """Listen for Redis messages and broadcast to WebSocket clients."""
        try:
            # Subscribe to channels
            await redis_manager.subscribe(settings.channel_features, self._handle_redis_message)
            await redis_manager.subscribe(settings.channel_threats, self._handle_redis_message)
            await redis_manager.subscribe(settings.channel_stats, self._handle_redis_message)
            
            logger.info("Redis listener started for WebSocket broadcasting")
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.error(f"Redis listener error: {e}")
    
    async def _handle_redis_message(self, message: dict) -> None:
        """Process incoming Redis message and broadcast to WebSocket clients."""
        msg_type = "packet"
        if message.get("anomaly") is True:
            msg_type = "threat"
        elif "packets_per_sec" in message:
            msg_type = "stats"
        
        ws_message = {
            "type": msg_type,
            "data": message,
            "timestamp": time.time()
        }
        
        channel_map = {
            "packet": "packets",
            "threat": "threats",
            "stats": "stats"
        }
        channel = channel_map.get(msg_type, "packets")
        await self.broadcast(channel, ws_message)
    
    async def stop(self) -> None:
        """Stop the WebSocket manager."""
        self._running = False
        
        if self._redis_listener_task:
            self._redis_listener_task.cancel()
            try:
                await self._redis_listener_task
            except asyncio.CancelledError:
                pass
        
        # Disconnect all clients
        for client_id in list(self.connections.keys()):
            await self.disconnect(client_id)
        
        logger.info("WebSocket manager stopped")
    
    def get_connection_count(self) -> int:
        """Get number of active connections."""
        return len(self.connections)
    
    def get_stats(self) -> dict:
        """Get connection statistics."""
        return {
            "total_connections": len(self.connections),
            "subscriptions": {
                client_id: list(conn.subscriptions)
                for client_id, conn in self.connections.items()
            }
        }


# Global WebSocket manager
ws_manager = WebSocketManager()