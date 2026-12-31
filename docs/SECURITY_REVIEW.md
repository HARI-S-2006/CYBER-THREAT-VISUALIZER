# Security & Privacy Review

## Controls Verified in Codebase
| Area | Control | Location |
|------|---------|----------|
| **Simulation safety** | `_is_safe_lab_target()` blocks external targets (`HTTP 400`); only `localhost`, loopback, and RFC1918 private IPs permitted in `REAL LOCAL` mode | `backend/api/simulation.py` |
| **Rate & duration bounds** | Server-side Pydantic enforcement: `rate` `1..500` PPS, `duration` `1..120` s (`HTTP 422` on violation) | `backend/api/simulation.py` |
| **Event schema validation** | Versioned Pydantic `NetworkEvent` rejects empty IPs and out-of-range ports (`0..65535`) | `backend/models/network_event.py` |
| **Payload privacy** | Metadata-only capture/features (IPs, ports, lengths, flags, stats); raw sensitive payloads are not stored | `backend/sniffer/packet_sniffer.py`, `backend/models/network_event.py` |
| **Secrets hygiene** | `.env` excluded in `.gitignore`; `.env.example` holds placeholder defaults only | `.gitignore`, `.env.example` |
| **Subprocess safety** | No shell interpolation (`shell=False`), fixed script allow-list inside `backend/scripts/`, explicit `PYTHONPATH` | `backend/api/simulation.py` |
| **Process isolation** | `stop-all.ps1` matches strictly project paths/command lines instead of global `taskkill /IM python.exe` or `docker system prune` | `scripts/stop-all.ps1` |
| **Error resilience** | React `ErrorBoundary` prevents blank screens on runtime/WebGL errors | `frontend/src/main.tsx`, `frontend/src/components/dashboard/GlobePanel.tsx` |

## Open Items / Limitations (Acceptable for Localhost Academic Demo)
1. **No authentication / RBAC**: REST and WebSocket endpoints are unauthenticated on localhost. Add JWT/API keys before exposing beyond loopback.
2. **Hardcoded localhost URLs in frontend**: Move `http://localhost:8000` / `ws://localhost:8000/ws/live` to Vite env variables (`VITE_API_URL`, `VITE_WS_URL`) for non-local deployments.
3. **Sklearn pickle warning**: `ml/models/anomaly_detector.pkl` loads with `InconsistentVersionWarning` (`1.8.0` → `1.9.1`). Retrain in the target runtime and avoid untrusted pickle files.
4. **No external TLS termination**: Local dev runs HTTP/WS; place behind a reverse proxy with TLS for remote access.
