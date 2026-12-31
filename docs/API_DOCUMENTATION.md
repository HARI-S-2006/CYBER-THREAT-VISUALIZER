# API Documentation — Cyber Threat Visualizer v2.0

Base URL: `http://localhost:8000`  
Interactive Swagger UI: `http://localhost:8000/docs`  
ReDoc: `http://localhost:8000/redoc`

## System & Health

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | API name, version (`2.0.0`), status, and docs/WebSocket paths |
| `GET` | `/health` | Individual dependency health (`redis`, `ml_model`, `websocket_clients`); returns `status: "healthy"` or `"degraded"` |
| `GET` | `/api/v1/system-status` | Detailed status for Redis (`host`/`port`), ML model (`loaded`/`threshold`), WebSocket client count, and simulation state |
| `GET` | `/api/v1/stats` | System stats (`packets_per_sec`, `total_packets`, `active_flows`, `threats_detected`, `anomaly_rate`, `uptime_seconds`) |

## Events, Threats & GeoIP

| Method | Endpoint | Query Params | Description |
|--------|----------|--------------|-------------|
| `GET` | `/api/v1/events` | `limit` (1–500), `offset` (>=0) | Recent flow events from Redis stream `network:features` |
| `GET` | `/api/v1/threats` | `threat_type`, `min_score` (0–1), `src_ip`, `dst_ip`, `limit`, `offset` | Recent detected threats from Redis stream `network:threats` |
| `GET` | `/api/v1/threats/stats` | `time_window` (`1h`, `6h`, `24h`, `7d`) | Threat counts by type/country and top attackers |
| `GET` | `/api/v1/connections` | `src_ip`, `dst_ip`, `protocol`, `anomaly`, `min_score`, `limit`, `offset` | Recent connection summaries |
| `GET` | `/api/v1/geoip/{ip}` | path `ip` | GeoIP lookup via cache / `ip-api.com` (private/loopback IPs return local fallback) |

## Attack Simulation Lab (Authorized Local Testing Only)

| Method | Endpoint | Body / Params | Description |
|--------|----------|---------------|-------------|
| `POST` | `/api/v1/simulation/start` | `{ attack_category, attack_type, target, rate (1–500), duration (1–120), mode }` | Starts synthetic Redis simulation (`SYNTHETIC`) or loopback/RFC1918 lab script (`REAL LOCAL`). Rejects external targets (`400`) and out-of-range rate/duration (`422`). |
| `POST` | `/api/v1/simulation/stop` | — | Terminates active simulation subprocess |
| `POST` | `/api/v1/simulation/reset` | — | Stops active simulation and resets status to `IDLE` |
| `GET` | `/api/v1/simulation/status` | — | `{ is_running, mode }` |

## WebSocket

- **Endpoint**: `ws://localhost:8000/ws/live`
- **Client → Server messages**: `{"type": "ping"}`, `{"type": "subscribe", "channel": "packets|threats|stats"}`, `{"type": "unsubscribe", "channel": "..."}`, `{"type": "get_stats"}`
- **Server → Client messages**: `welcome`, `pong`, `subscribed`, `unsubscribed`, `packet`, `threat`, `stats`, `error`
