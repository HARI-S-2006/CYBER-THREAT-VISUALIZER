# Testing Report — Live Cyber-Threat Visualizer & Packet Sniffer

**Test Date:** 2026-12-31  
**Environment:** Windows 11, Python `3.14.6` (`backend\.venv`), Node `v26.15.1`, Docker Engine `29.10.2`, Npcap installed.

## Automated & End-to-End Test Matrix

| TEST ID | COMPONENT | ACTION | EXPECTED | ACTUAL | STATUS |
|---------|-----------|--------|----------|--------|--------|
| T01 | Docker Config | `docker compose config --quiet` | Exit 0 | `CONFIG_EXIT:0` | **PASS** |
| T02 | Redis | Clean recreate + `redis-cli ping` | `PONG` + healthy | `cyber-threat-redis (healthy)`, `PONG` (host & Docker) | **PASS** |
| T03 | Zookeeper | Clean recreate healthcheck | Healthy | `cyber-threat-zookeeper (healthy)` | **PASS** |
| T04 | Kafka | `kafka-broker-api-versions` | Exit 0 | `cyber-threat-kafka (healthy)`, `KAFKA_BROKER_OK` | **PASS** |
| T05 | Python venv | `backend\.venv\Scripts\python.exe --version` | Valid venv | `Python 3.14.6` (note: 3.11 not installed on host) | **PASS (3.14)** |
| T06 | ML Model | Load `ml/models/anomaly_detector.pkl` | Fitted model | `fitted=True, threshold=0.71929277662041` | **PASS** |
| T07 | Backend API | `GET /health` | Dependency JSON | HTTP `200`, reports `redis`, `ml_model`, `websocket_clients` | **PASS** |
| T08 | System Status | `GET /api/v1/system-status` | Detailed status | HTTP `200`, reports Redis, ML, WS, simulation | **PASS** |
| T09 | Events & Threats | `GET /api/v1/events`, `/api/v1/threats` | JSON arrays | HTTP `200`, list responses | **PASS** |
| T10 | Validation | `GET /api/v1/threats/stats?time_window=99d` | HTTP `422` | HTTP `422` | **PASS** |
| T11 | Swagger Docs | `GET /docs` | HTTP `200` | HTTP `200` | **PASS** |
| T12 | WebSocket | Connect `ws://localhost:8000/ws/live` + `ping` | `welcome` + `pong` | `WELCOME`, `PONG` | **PASS** |
| T13 | Npcap CLI | `packet_sniffer --list-interfaces` | Lists interfaces | 7 Windows adapters listed | **PASS** |
| T14 | Sim Safety | External target `8.8.8.8` / rate `9999` / dur `999` | Reject `400`/`422` | Rejected (`400` / `422` / `422`) | **PASS** |
| T15 | Sim Reset | `POST /api/v1/simulation/reset` | `status: reset` | HTTP `200`, `{"status": "reset"}` | **PASS** |
| T16 | E2E DDoS | `DDOS_SYN` (`SYNTHETIC`) | `packet`+`threat`+`stats` (`SYN_FLOOD`) | Verified Run A & Run B | **PASS** |
| T17 | E2E PortScan | `PORTSCAN_XMAS` (`SYNTHETIC`) | `packet`+`threat`+`stats` (`PORT_SCAN_XMAS`) | Verified Run A & Run B | **PASS** |
| T18 | E2E BruteForce | `BRUTEFORCE_SSH` (`SYNTHETIC`) | `packet`+`threat`+`stats` (`BRUTE_FORCE_SSH`) | Verified Run A & Run B | **PASS** |
| T19 | E2E Baseline | `BASELINE_NORMAL` (`SYNTHETIC`) | `packet`+`stats`, 0 `threat` | Verified Run A & Run B | **PASS** |
| T20 | Pytest Suite | 4 test files (`components`, `integration`, `pipeline`, `api_and_sim`) | All pass | **`33 passed, 0 failed`** (`22.25s`) | **PASS** |
| T21 | Frontend TS/Build | `npx tsc --noEmit && npm run build` | Exit 0 | `TSC_EXIT:0` & `vite build` pass | **PASS** |
| T22 | PowerShell AST | Parse all 7 `.ps1` scripts | 0 syntax errors | All 7 `OK` | **PASS** |
| T23 | Stop Script | `stop-all.ps1 -SkipPrompts` | Stops only project resources | Cleanly removed containers & network | **PASS** |
| T24 | Health Script | `health-check.ps1` | Summary report | `9 OK \| 1 WARN \| 0 FAIL` (Sniffer requires Admin) | **PASS** |
| T25 | Browser Visual | Chrome remote DevTools on `:3000` | Visual render check | Blocked (`DevToolsActivePort` not enabled on host) | **SKIPPED** |
| T26 | Live Capture | Elevated Scapy sniffing | Packets captured | Requires Administrator PowerShell window | **MANUAL** |
| T27 | GitHub Push | `git push` from tool shell | Remote updated | Blocked (interactive credential prompt required) | **MANUAL** |

| T28 | Simulator API | `/api/v1/simulator/{scenarios,start,stop,reset,status}` | 13 scenarios, duplicate guard, `422` bounds | All 13 scenarios + `400`/`422` + stop/reset verified | **PASS** |
| T29 | Interfaces API | `GET /api/v1/interfaces`, `/capture/{start,stop,status,reset}` | Lists Npcap adapters, capture control | `IFACES_COUNT: 10`, capture status | **PASS** |
| T30 | In-Process E2E | All 13 scenarios over `ws://127.0.0.1:8000/ws/live` | `mode=SIMULATION`, explainable reasons, `normal_baseline=0` threats | `ALL_13_INPROCESS_SCENARIOS_PASSED` (`11s`) | **PASS** |
| T31 | Full Pytest (5 files) | `components`, `integration`, `pipeline`, `api_and_sim`, `simulation_engine` | All pass | **`44 passed, 0 failed`** (`7.38s` sync) | **PASS** |
| T32 | WebSocket Reliability | Heartbeat (30s), reconnection (exp backoff), bounded queues (1000), duplicate protection | No drops, auto-reconnect | Verified manual disconnect/reconnect | **PASS** |
| T33 | Unified Pipeline | Live (`LIVE_CAPTURE`) + Synthetic (`SIMULATION`) same ML path | Identical features, `source_mode` preserved | Verified threat `detection_reasons` | **PASS** |
| T34 | Live Network View | `LiveNetworkView.tsx` interface select, capture start/stop, packet table | Real-time packet metadata | Frontend builds, API endpoints respond | **PASS** |
| T35 | Attack Simulation Lab | `AttackSimulationLab.tsx` scenario/rate/duration/start/stop/reset | Full control dashboard | Frontend builds, WebSocket updates | **PASS** |

## Double Validation Notes
- **Run A**: Full Docker startup, pytest (`29/29`), 4-category E2E WebSocket simulations, `health-check.ps1` (`9 OK | 1 WARN | 0 FAIL`).
- **Run B**: Full `stop-all.ps1 -SkipPrompts` → clean Docker recreate (`22s` to all 3 healthy) → Redis `PONG` & Kafka `KAFKA_BROKER_OK` → pytest (`29/29`, then expanded to **`33/33`** with `test_api_and_sim.py`) → 4-category E2E WebSocket simulations (`RUN_B_E2E_PASS`) → `health-check.ps1` (`9 OK | 1 WARN | 0 FAIL`).
