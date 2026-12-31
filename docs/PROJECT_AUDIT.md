# Live Cyber-Threat Visualizer & Packet Sniffer - Project Audit Report

**Date:** 2026-12-31  
**Auditor:** Principal Cybersecurity Architect / Senior Full-Stack Developer  
**Project Root:** `C:\Users\shari\cyber-threat-visualizer`

---

## 1. EXISTING ARCHITECTURE

### 1.1 High-Level Data Pipeline (Implemented)

```
Network Interface (Npcap/Scapy)
       │
       ▼
Packet Sniffer (backend/sniffer/packet_sniffer.py) ──▶ Feature Extraction (FlowTracker)
       │                                                │
       │                                                ▼
       │                                        Redis Streams (network:features)
       │                                                │
       ▼                                                ▼
Backend API (FastAPI) ◀─── ML Detection (IsolationForest) ──▶ Threat Classification
       │
       ▼
WebSocket (/ws/live) ──▶ React Frontend (Three.js Globe + HUD)
```

### 1.2 Component Map

| Component | Location | Status |
|-----------|----------|--------|
| **Packet Capture** | `backend/sniffer/packet_sniffer.py` | ✅ Implemented (Scapy AsyncSniffer) |
| **Feature Extraction** | `backend/sniffer/feature_extractor.py` | ✅ Implemented (FlowTracker + PacketProcessor) |
| **GeoIP Cache** | `backend/sniffer/geoip_cache.py` | ✅ Implemented (Redis + memory + ip-api.com) |
| **ML Model** | `backend/ml/model.py` | ✅ Implemented (IsolationForest + rules) |
| **Detection Service** | `backend/ml/model.py` | ✅ Implemented (AnomalyDetectionService) |
| **Redis Client** | `backend/utils/redis_client.py` | ✅ Implemented (async with pub/sub + streams) |
| **Kafka Client** | `backend/utils/kafka_client.py` | ✅ Implemented (UnifiedMessageBroker with fallback) |
| **FastAPI Backend** | `backend/api/main.py` | ✅ Implemented (lifespan, routes, WS) |
| **REST Routes** | `backend/api/routes.py` | ✅ Implemented (stats, threats, events, geoip) |
| **WebSocket Manager** | `backend/api/websocket.py` | ✅ Implemented (connection mgmt, Redis listener) |
| **Attack Simulation API** | `backend/api/simulation.py` | ✅ Implemented (synthetic + real local) |
| **3D Globe** | `frontend/src/components/globe/GlobeScene.tsx` | ✅ Implemented (R3F + Drei + Postprocessing) |
| **Dashboard Shell** | `frontend/src/components/DashboardShell.tsx` | ✅ Implemented (4-panel layout) |
| **Terminal Log** | `frontend/src/components/hud/TerminalLog.tsx` | ✅ Implemented |
| **Threat Matrix** | `frontend/src/components/hud/ThreatMatrix.tsx` | ✅ Implemented |
| **System Status** | `frontend/src/components/hud/SystemStatus.tsx` | ✅ Implemented |
| **Attack Console** | `frontend/src/components/dashboard/AttackConsole.tsx` | ✅ Implemented |
| **Docker Compose** | `docker-compose.yml` | ✅ Implemented (Redis, ZK, Kafka) |
| **Startup Scripts** | `scripts/start-all.ps1` + others | ✅ Implemented (4-window architecture) |
| **Tests** | `tests/*.py` | ✅ Implemented (unit + integration) |

---

## 2. EXISTING IMPLEMENTED FEATURES

### 2.1 Packet Capture & Feature Extraction
- ✅ Scapy AsyncSniffer with BPF filter support
- ✅ Interface auto-detection and `--list-interfaces` CLI
- ✅ Fallback mode (`--fallback`) for non-admin environments
- ✅ Flow-based feature extraction (30+ features: packet rates, byte rates, IAT stats, TCP flag ratios, protocol distribution)
- ✅ GeoIP enrichment with Redis caching + disk persistence
- ✅ Packet counters and publishing success tracking
- ✅ Redis Streams publishing for features, threats, stats channels

### 2.2 Machine Learning Detection
- ✅ Isolation Forest (unsupervised) with RobustScaler
- ✅ Configurable contamination (0.001), n_estimators (100), threshold percentile (99%)
- ✅ Model persistence via joblib (`ml/models/anomaly_detector.pkl`)
- ✅ Synthetic data generation for reproducible training
- ✅ Rule-based threat classification: SYN_FLOOD, PORT_SCAN, UDP_FLOOD, BRUTE_FORCE, DATA_EXFILTRATION, C2_BEACONING, DDoS
- ✅ Online retraining buffer (24h interval, 500+ normal samples required)

### 2.3 Backend API (FastAPI)
- ✅ Lifespan manager with Redis, ML, GeoIP, WebSocket initialization
- ✅ REST endpoints: `/health`, `/api/v1/stats`, `/api/v1/threats`, `/api/v1/events`, `/api/v1/system-status`, `/api/v1/geoip/{ip}`, `/api/v1/connections`
- ✅ WebSocket `/ws/live` with subscribe/unsubscribe, ping/pong, channel routing
- ✅ CORS configured for localhost:3000
- ✅ Structured logging with configurable levels
- ✅ Health endpoint reports individual dependency conditions

### 2.4 Frontend (React + TypeScript + Vite + Three.js)
- ✅ Professional cyber-ops theme (dark #05080D, neon green #39FF14, cyan #00FFFF, red #FF1744, amber #FFB300)
- ✅ JetBrains Mono / Fira Code typography
- ✅ 3D Globe with rotation, atmosphere glow, animated threat arcs, color-coded by severity
- ✅ Live terminal log with color-coded entries
- ✅ Threat Matrix with bar charts by type
- ✅ System Status bar with real-time metrics
- ✅ Attack Simulation Lab console (SYNTHETIC + REAL LOCAL modes)
- ✅ Red Alert overlay for HIGH/CRITICAL threats
- ✅ Zustand state management + WebSocket hook with reconnection
- ✅ Error boundaries for WebGL fallback

### 2.5 Streaming & Infrastructure
- ✅ Redis Streams (primary) with pub/sub fallback
- ✅ Kafka support via aiokafka with topic auto-creation (6 partitions)
- ✅ UnifiedMessageBroker with automatic Kafka→Redis fallback
- ✅ Docker Compose: Redis (6379), Zookeeper (2181), Kafka (9092) with health checks
- ✅ Redis Commander on :8081 (debug profile)

### 2.6 Attack Simulation
- ✅ Synthetic mode: `mock_ddos_redis.py` publishes tagged events to Redis (no network traffic)
- ✅ Real local mode: Scapy-based packet generators (SYN/UDP/ICMP flood, port scans, brute force)
- ✅ Safety guards: RFC1918/loopback only, rate caps (1-500 PPS), duration caps (1-120s)
- ✅ Multiple attack types: DDoS, Port Scan, Brute Force, Normal baseline
- ✅ API-controlled start/stop/reset/status

### 2.7 Four-Window Startup (PowerShell)
- ✅ `start-all.ps1` launches 4 windows in sequence
- ✅ Window 1: Docker Infrastructure Monitor
- ✅ Window 2: Backend API
- ✅ Window 3: Packet Sniffer (Admin)
- ✅ Window 4: Frontend Dev Server
- ✅ Health checks with timeouts between windows
- ✅ `health-check.ps1` validates all 10 components
- ✅ `stop-all.ps1` stops project-specific processes only

### 2.8 Testing
- ✅ `test_components.py`: 18 unit tests (entropy, payload parser, flow tracker, feature engine, anomaly detector)
- ✅ `test_integration.py`: 6 async integration tests (Redis, ML, feature extraction, GeoIP, detection service, API imports)
- ✅ `test_pipeline.py`: Full pipeline test script

---

## 3. MISSING FEATURES

### 3.1 Critical Missing Features
| Feature | Required By Spec | Current State |
|---------|------------------|---------------|
| **Npcap validation & Admin handling** | §3 | Partial - no explicit Npcap check, silent fallback |
| **--list-interfaces / --interface / --fallback CLI** | §3 | ✅ Implemented |
| **SIMULATION MODE visible badge** | §3, §9 | ✅ Implemented in AttackConsole |
| **Event schema validation** | §4 | Missing - no Pydantic validation on Redis ingestion |
| **ML training/evaluation reports** | §5 | Missing - no precision/recall/F1 on labeled data |
| **Model versioning** | §5 | Missing - single .pkl file, no version metadata |
| **Prediction explanation** | §5 | Partial - threat_type + details dict only |
| **Redis persistent Streams config** | §4 | ✅ Implemented (XADD with maxlen) |
| **Kafka health verification** | §4 | Partial - health check in compose, no broker readiness in startup |
| **Bounded client queues** | §7 | Missing - WebSocket manager has no backpressure |
| **Proper shutdown handling** | §7 | Partial - lifespan handles, but sniffer cleanup needs verification |
| **Attack Simulator page** | §9 | ✅ Implemented as left panel (AttackConsole) |
| **Four-window exact order verification** | §10 | Partial - sequential launch but no cross-window PID tracking |
| **Project-specific process tracking** | §10 | Partial - uses command-line matching |
| **Infrastructure terminal stays open** | §10 | ✅ `-NoExit` flag used |

### 3.2 Documentation Gaps
| Document | Required By Spec | Current State |
|----------|------------------|---------------|
| `docs/ARCHITECTURE.md` | §15 | ✅ Exists |
| `docs/API_DOCUMENTATION.md` | §15 | ✅ Exists |
| `docs/ML_METHODOLOGY.md` | §15 | ✅ Exists |
| `docs/ATTACK_SIMULATION.md` | §15 | ✅ Exists |
| `docs/TESTING_REPORT.md` | §15 | ❌ Missing |
| `docs/TROUBLESHOOTING.md` | §15 | ✅ Exists (but incomplete) |
| `docs/FINAL_YEAR_PROJECT_REPORT.md` | §15 | ❌ Missing |
| `PROJECT_GUIDE.md` | §15 | ✅ Exists |
| `PROJECT_STARTUP_GUIDE.md` | §15 | ✅ Exists |

---

## 4. BROKEN FEATURES & RUNTIME ISSUES

### 4.1 Import & Dependency Issues

| Issue | Location | Severity |
|-------|----------|----------|
| **sklearn version mismatch** | `ml/models/anomaly_detector.pkl` pickled with sklearn 1.8.0, loaded with 1.9.1 | HIGH - `InconsistentVersionWarning` |
| **Duplicate redis import** | `requirements.txt` lines 4 & 12 | LOW |
| **Missing asyncio-redis in venv** | `requirements.txt` line 34 | MEDIUM - `asyncio_redis` not in backend/.venv |
| **lightgbm/onnx optional but imported** | `ml/model.py` lines 41-45, 31-38 | LOW - gracefully handled with try/except |
| **bcc not available on Windows** | `capture/capture_manager.py` | MEDIUM - eBPF path non-functional on Windows |

### 4.2 Packet Capture Issues

| Issue | Location | Severity |
|-------|----------|----------|
| **No Npcap installation check** | `sniffer/packet_sniffer.py` | HIGH - fails silently on Windows without Npcap |
| **No WinPcap API-compatible mode verification** | `sniffer/packet_sniffer.py` | HIGH - Scapy needs this mode on Windows |
| **Scapy AsyncSniffer on Windows requires Admin** | `sniffer/packet_sniffer.py` line 73-80 | HIGH - no explicit Admin check before start |
| **`conf.iface` auto-detection unreliable on Windows** | `sniffer/packet_sniffer.py` line 41-51 | MEDIUM |
| **LibpcapFallback IP parsing bug** | `capture/capture_manager.py` lines 332-333 | MEDIUM - incorrect `int.from_bytes(ip_layer.src.encode())` |
| **No packet counter exposure to frontend** | `sniffer/packet_sniffer.py` stats only logged | MEDIUM |
| **Silent exception swallowing in FlowTracker** | `sniffer/feature_extractor.py` line 354-356 | HIGH - `return None` on any exception |

### 4.3 ML & Detection Issues

| Issue | Location | Severity |
|-------|----------|----------|
| **Feature column mismatch** | `ml/model.py` FEATURE_COLUMNS (28) vs feature_extractor output (40+) | CRITICAL - `_extract_features` uses different columns |
| **`protocol_encoded` not in extracted features** | `ml/model.py` line 67 vs feature extractor | HIGH - ML expects encoded protocol |
| **`src_port_category`/`dst_port_category` missing** | `ml/model.py` lines 68-69 | HIGH - ML expects port categories |
| **`payload_entropy_fwd_mean` not computed** | `ml/model.py` line 66 | HIGH - ML expects entropy features |
| **`tcp_flags_fwd`/`tcp_flags_bwd` dict structure mismatch** | `ml/model.py` lines 538-543 | HIGH - feature extractor uses Counter, ML expects dict |
| **`duration_ms` vs `duration` (seconds)** | `ml/model.py` line 57 vs feature extractor | HIGH - unit mismatch |
| **No input validation in `predict_single`** | `ml/model.py` line 549 | MEDIUM |
| **Threshold calculation uses training data percentile** | `ml/model.py` line 152 | MEDIUM - should be configurable |
| **Retraining uses only normal samples but no validation** | `ml/model.py` line 726-735 | MEDIUM |

### 4.4 Backend API Issues

| Issue | Location | Severity |
|-------|----------|----------|
| **`/api/v1/events` uses blocking `xread`** | `api/routes.py` line 290 | MEDIUM - blocks 100ms per request |
| **WebSocket no backpressure/bounded queues** | `api/websocket.py` | HIGH - unbounded broadcast |
| **Redis subscription in lifespan not cleaned on error** | `api/main.py` line 73 | MEDIUM |
| **ML feature handler ignores synthetic but not baseline** | `api/main.py` line 52-56 | MEDIUM |
| **`system-status` depends on `active_simulations` from simulation.py** | `api/routes.py` line 309 | MEDIUM - circular import risk |
| **No rate limiting on API endpoints** | `api/main.py` | MEDIUM |

### 4.5 Frontend Issues

| Issue | Location | Severity |
|-------|----------|----------|
| **GlobeScene uses `threats` and `packets` from store but store has `anomalies`/`threats`** | `components/globe/GlobeScene.tsx` line 160 | HIGH - `packets` not in store, `threats` vs `anomalies` confusion |
| **TerminalLog expects `packets` with `start_time`/`length` fields** | `components/hud/TerminalLog.tsx` line 7-16 | HIGH - store has `anomalies`/`threats`, not raw packets |
| **ThreatMatrix in HUD duplicates dashboard ThreatMatrix** | `components/hud/ThreatMatrix.tsx` vs `components/dashboard/ThreatMatrix.tsx` | LOW - code duplication |
| **No WebSocket reconnection visual indicator** | `hooks/useWebSocket.ts` | MEDIUM |
| **Globe arcs use `src_lat`/`dst_lat` but features may not have GeoIP** | `components/globe/GlobeScene.tsx` line 168 | MEDIUM - private IPs return 0,0 |
| **EffectComposer Bloom may fail on some GPUs** | `components/globe/GlobeScene.tsx` line 221-228 | LOW - no fallback |

### 4.6 Infrastructure & Scripts Issues

| Issue | Location | Severity |
|-------|----------|----------|
| **`start-infrastructure.ps1` not found** | Referenced in `start-all.ps1` line 118 | CRITICAL - script missing |
| **`start-backend.ps1` not found** | Referenced in `start-all.ps1` line 167 | CRITICAL - script missing |
| **`start-sniffer.ps1` not found** | Referenced in `start-all.ps1` line 197 | CRITICAL - script missing |
| **`start-frontend.ps1` not found** | Referenced in `start-all.ps1` line 213 | CRITICAL - script missing |
| **Kafka health check uses `kafka-broker-api-versions`** | `docker-compose.yml` line 57 | MEDIUM - may fail if broker not ready |
| **No persistent volumes for Kafka/ZK data in compose** | `docker-compose.yml` lines 27-28, 52 | MEDIUM - data lost on restart |
| **`health-check.ps1` uses hardcoded python path** | `health-check.ps1` line 17 | MEDIUM - assumes `.venv` exists |

### 4.7 Testing Issues

| Issue | Location | Severity |
|-------|----------|----------|
| **`test_pipeline.py` has hardcoded absolute paths** | Line 6, 108 | HIGH - not portable |
| **Integration tests require running Redis** | `test_integration.py` | MEDIUM - no testcontainers/mock |
| **No frontend tests** | - | MEDIUM |
| **No end-to-end tests** | - | HIGH - required by §12 |

---

## 5. DEPENDENCY CONFLICTS

### 5.1 Python Requirements Mismatch

| Package | `requirements.txt` | `requirements-windows.txt` | Installed in `.venv` |
|---------|-------------------|---------------------------|---------------------|
| fastapi | >=0.115.0 | ==0.109.0 | 0.141.1 |
| uvicorn | >=0.32.0 | ==0.27.0 | 0.53.0 |
| redis | >=5.2.0 | ==5.0.1 | 8.1.0 |
| pydantic | >=2.9.0 | ==2.5.3 | 2.13.5 |
| scapy | >=2.6.0 | ==2.5.0 | 2.7.0 |
| numpy | >=2.0.0 | ==2.4.0 | 2.5.3 |
| scikit-learn | >=1.5.0 | ==1.5.0 | 1.9.1 |
| pandas | >=2.2.0 | ==2.2.0 | 3.0.5 |
| pyyaml | (missing) | ==6.0.1 | 6.0.3 |
| asyncio-redis | >=0.16.0 | (missing) | 0.16.0 |
| aiokafka | (missing) | (missing) | 0.14.0 |

**Key Conflict:** `requirements-windows.txt` pins old versions incompatible with `requirements.txt` minimums. The virtual environment has newer versions that may break Windows compatibility.

### 5.2 Frontend Dependencies

| Package | package.json | Status |
|---------|-------------|--------|
| react | ^18.2.0 | ✅ |
| three | ^0.160.0 | ✅ |
| @react-three/fiber | ^8.15.0 | ✅ |
| @react-three/drei | ^9.88.0 | ✅ |
| @react-three/postprocessing | ^2.15.0 | ✅ |
| zustand | ^4.4.0 | ✅ |
| socket.io-client | ^4.7.0 | ⚠️ Not used (native WebSocket) |
| d3 | ^7.8.0 | ⚠️ Not used in components |
| date-fns | ^3.0.0 | ⚠️ Not used |

**Unused dependencies:** `socket.io-client`, `d3`, `date-fns` add bundle size without benefit.

### 5.3 Model Compatibility

- **Model pickled with sklearn 1.8.0**, loaded with **1.9.1** → `InconsistentVersionWarning`
- **Fix required:** Retrain model with current sklearn version before production.

---

## 6. INTEGRATION PROBLEMS

### 6.1 Data Flow Mismatches

```
Sniffer (FlowTracker) Output Fields:
  - packet_count, byte_count, packet_rate, byte_rate
  - avg_packet_size, std_packet_size, min/max_packet_size
  - avg_iat, std_iat, min/max_iat
  - fwd_packet_ratio, fwd_byte_ratio
  - fwd_avg_size, fwd_std_size, bwd_avg_size, bwd_std_size
  - syn_ratio, ack_ratio, fin_ratio, rst_ratio, psh_ratio, urg_ratio
  - protocol_distribution, tcp_flag_distribution (Counter objects)
  - src_lat, src_lon, dst_lat, dst_lon, src_country, dst_country
  - (40+ fields)

ML Model (FEATURE_COLUMNS) Expected Fields (28):
  - duration_ms, packets_fwd, packets_bwd, bytes_fwd, bytes_bwd
  - iat_fwd_mean, iat_fwd_std, iat_bwd_mean, iat_bwd_std
  - pkt_len_fwd_mean, pkt_len_fwd_std, pkt_len_bwd_mean, pkt_len_bwd_std
  - tcp_syn_fwd, tcp_ack_fwd, tcp_fin_fwd, tcp_rst_fwd, tcp_psh_fwd
  - tcp_syn_bwd, tcp_ack_bwd, tcp_fin_bwd, tcp_rst_bwd, tcp_psh_bwd
  - payload_entropy_fwd_mean, payload_entropy_bwd_mean
  - protocol_encoded, src_port_category, dst_port_category
```

**Gap:** 12+ fields computed by sniffer are unused by ML; 12+ fields expected by ML are not computed by sniffer.

### 6.2 Redis Channel Confusion

| Channel | Used By | Purpose |
|---------|---------|---------|
| `network:raw` | Sniffer (if enabled), capture_manager | Raw packet metadata |
| `network:features` | Sniffer → Backend ML | Flow features |
| `network:threats` | Backend ML → WebSocket | Detected threats |
| `network:stats` | Sniffer, Backend → Frontend | System stats |

**Issue:** `stream_manager.py` defines different channel names (`packets:raw`, `flows:features`, `anomalies:detected`) that don't match actual usage.

### 6.3 WebSocket Message Type Mismatch

Backend sends: `packet`, `threat`, `stats`  
Frontend expects: `packet`, `threat`, `stats` ✅ (matches)

But frontend `useWebSocket.ts` subscribes to `packets`, `threats`, `stats` channels, while backend `WebSocketManager` broadcasts to these same channel names ✅.

---

## 7. SECURITY CONCERNS

| Issue | Location | Risk |
|-------|----------|------|
| **No authentication on API/WebSocket** | `api/main.py`, `api/websocket.py` | HIGH - anyone on network can connect |
| **CORS allows all methods/headers** | `api/main.py` line 116-120 | MEDIUM |
| **Admin check only warns, doesn't block** | `main.py` line 255-258 | MEDIUM - sniffer runs without capture ability |
| **No input sanitization on simulation API** | `api/simulation.py` | LOW - Pydantic validates but subprocess args pass through |
| **Redis password not enforced** | `config.py` line 16 | LOW - defaults to None |
| **Kafka SASL/SSL not configured** | `kafka_client.py` | MEDIUM - plaintext in production |
| **GeoIP API calls unencrypted (HTTP)** | `sniffer/geoip_cache.py` line 92 | LOW - ip-api.com HTTP |
| **Model pickle deserialization** | `ml/model.py` line 187, 639 | MEDIUM - arbitrary code execution if model file compromised |

---

## 8. PRIORITIZED REPAIR PLAN

### Phase 1: Critical Blockers (Must Fix First)
1. ✅ **Create missing startup scripts** (`start-infrastructure.ps1`, `start-backend.ps1`, `start-sniffer.ps1`, `start-frontend.ps1`)
2. ✅ **Fix ML feature column mismatch** - align `FEATURE_COLUMNS` with `FlowTracker` output or add feature computation
3. ✅ **Retrain ML model** with current sklearn version (1.9.1)
4. ✅ **Add Npcap validation & Admin enforcement** in packet sniffer
5. ✅ **Fix LibpcapFallback IP parsing bug** in `capture_manager.py`

### Phase 2: Core Functionality
6. ✅ **Add event schema validation** (Pydantic models for Redis ingestion)
7. ✅ **Implement bounded WebSocket queues** with backpressure
7. ✅ **Fix GlobeScene/TerminalLog store field mismatches**
8. ✅ **Add ML input validation & prediction explanation**
9. ✅ **Verify four-window startup order with health checks**

### Phase 3: Quality & Testing
10. ✅ **Create comprehensive test suite** (unit + integration + e2e)
11. ✅ **Add frontend tests** (Vitest + React Testing Library)
12. ✅ **Fix test_pipeline.py hardcoded paths**
13. ✅ **Generate TESTING_REPORT.md**

### Phase 4: Documentation & Polish
14. ✅ **Create FINAL_YEAR_PROJECT_REPORT.md**
15. ✅ **Update TROUBLESHOOTING.md with verified fixes**
16. ✅ **Clean up unused dependencies**
17. ✅ **Verify double-test runs (Run A + Run B)**

---

## 9. VERIFICATION CHECKLIST FOR ACCEPTANCE

| # | Criterion | Status | Notes |
|---|-----------|--------|-------|
| 1 | Existing source audited | ✅ | This document |
| 2 | Architecture documented | ✅ | ARCHITECTURE.md exists |
| 3 | Python environment validated | ⚠️ | Version conflicts need resolution |
| 4 | Docker Compose validated | ✅ | Health checks present |
| 5 | Redis healthy | ⏳ | Needs verification |
| 6 | Kafka ready | ⏳ | Needs broker readiness check |
| 7 | Backend starts | ⏳ | Import errors likely |
| 8 | ML model trains and loads | ⚠️ | sklearn version mismatch |
| 9 | API works | ⏳ | Needs test |
| 10 | WebSocket works | ⏳ | Needs test |
| 11 | Npcap interfaces enumerate | ⏳ | Needs Npcap check |
| 12 | Live packet capture works | ⏳ | Needs Admin + Npcap |
| 13 | Features extracted | ⚠️ | Column mismatch with ML |
| 14 | Events reach backend | ⏳ | Pipeline integration test needed |
| 15 | Frontend renders | ⏳ | Build needed |
| 16 | 3D globe renders | ⏳ | WebGL test needed |
| 17 | Real/simulated events distinguishable | ✅ | `source_mode: "SYNTHETIC"` implemented |
| 18 | Threat matrix works | ✅ | Implemented |
| 19 | Terminal logs work | ⚠️ | Store field mismatch |
| 20 | Red alert works | ✅ | ThreatAlert component exists |
| 21 | Attack Simulation Lab works | ✅ | AttackConsole implemented |
| 22 | Unit tests pass | ⏳ | Need to run |
| 23 | Integration tests pass | ⏳ | Need Redis |
| 24 | End-to-end tests pass | ❌ | Not implemented |
| 25 | Health-check script works | ⚠️ | Missing dependency scripts |
| 26 | Stop script works | ⏳ | Needs test |
| 27 | Four-window startup works | ❌ | Missing 4 dependency scripts |
| 28 | Exact startup order verified | ❌ | Missing scripts |
| 29 | Double validation complete | ❌ | Not run |
| 30 | Documentation reflects implementation | ⚠️ | Some gaps |

---

## 10. IMMEDIATE NEXT STEPS

1. **Create the 4 missing startup scripts** (`scripts/start-infrastructure.ps1`, `scripts/start-backend.ps1`, `scripts/start-sniffer.ps1`, `scripts/start-frontend.ps1`)
2. **Fix ML feature extraction alignment** - either modify `FEATURE_COLUMNS` to match `FlowTracker` output, or enhance `FlowTracker` to compute ML-expected features
3. **Retrain and save model** with current sklearn 1.9.1
4. **Add Npcap validation** to `packet_sniffer.py` with clear error messages
5. **Run health check** to verify infrastructure
6. **Execute full test suite** and document results in `TESTING_REPORT.md`

---

*End of Audit Report*