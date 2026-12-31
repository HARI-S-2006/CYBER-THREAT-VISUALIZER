# Final Year Project Report — Live Cyber-Threat Visualizer & Packet Sniffer

## 1. Abstract
This project implements a decoupled, real-time network intrusion detection and 3D visualization platform for Windows 11 (with an optional Linux/WSL eBPF research path). Network metadata is captured via Npcap/Scapy, buffered and broadcast through Docker-hosted Redis (with Kafka infrastructure ready alongside), analyzed by an asynchronous FastAPI service running an `IsolationForest` anomaly detector plus heuristic rules, and streamed over WebSockets to a React + Three.js 3D Cyber-Ops Command Center.

## 2. Problem Statement & Objectives
Traditional command-line packet analyzers (e.g., Wireshark/tcpdump) provide dense tabular output that makes rapid situational awareness difficult for operators and students. The objectives of this system are to:
1. Capture network packet metadata safely without storing sensitive payload bodies.
2. Separate raw capture, message transport, ML analysis, API serving, and 3D visualization into decoupled services.
3. Combine unsupervised anomaly detection (`IsolationForest`) with interpretable rule-based threat labels.
4. Provide a safe, bounded **Attack Simulation Lab** for repeatable classroom/viva demonstrations without generating external network attacks.
5. Expose clear operational health checks and a reproducible 4-window Windows startup workflow.

## 3. System Architecture & Data Flow
```text
Network Interface (Npcap/Scapy on Windows)
        -> Feature Extraction (flow metadata, sizes, rates, TCP flags)
        -> Redis Pub/Sub & Streams (+ Kafka broker in Docker Compose)
        -> FastAPI Backend (async REST + IsolationForest ML + rules)
        -> WebSocket /ws/live
        -> React + Vite + Three.js/R3F 3D Globe & SOC HUD
```

See [ARCHITECTURE.md](ARCHITECTURE.md), [API_DOCUMENTATION.md](API_DOCUMENTATION.md), [ML_METHODOLOGY.md](ML_METHODOLOGY.md), and [ATTACK_SIMULATION.md](ATTACK_SIMULATION.md).

## 4. Implementation Summary
- **Backend**: FastAPI (`backend/api/main.py`, `routes.py`, `schemas.py`, `simulation.py`, `websocket.py`), Redis client (`backend/utils/redis_client.py`), `IsolationForest` ML service (`backend/ml/model.py`), GeoIP cache (`backend/sniffer/geoip_cache.py`).
- **Capture**: Scapy `AsyncSniffer` with `--list-interfaces`, `--interface`, `--filter`, and `--fallback` CLI flags (`backend/sniffer/packet_sniffer.py`).
- **Infrastructure**: Docker Compose (`redis:7-alpine`, `confluentinc/cp-zookeeper:7.5.0`, `confluentinc/cp-kafka:7.5.0`) with healthchecks and `service_healthy` startup ordering.
- **Frontend**: React 18, TypeScript, Vite 5, Tailwind CSS, Zustand, Three.js / React Three Fiber (`DashboardShell`, `GlobePanel`, `GlobeScene`, `AttackConsole`, `ThreatPanel`, `MetricsBar`, `ThreatMatrix`, `TerminalLog`, `SystemStatus`, `ThreatAlert`, `ErrorBoundary`).
- **Operations**: 4-window Windows startup (`scripts/start-all.ps1`: Infrastructure Monitor → Backend → Packet Sniffer → Frontend), `scripts/health-check.ps1`, and project-scoped `scripts/stop-all.ps1`.

## 5. Testing & Measured Results
- **Automated suite (`pytest`)**: **`33 passed, 0 failed`** across `test_components.py` (18), `test_integration.py` (6), `test_pipeline.py` (5), and `test_api_and_sim.py` (4).
- **Double validation**: Two full infrastructure/test/simulation runs verified `DDOS_SYN` (`SYN_FLOOD`), `PORTSCAN_XMAS` (`PORT_SCAN_XMAS`), `BRUTEFORCE_SSH` (`BRUTE_FORCE_SSH`), and `BASELINE_NORMAL` (zero false threats).
- **ML evaluation note**: Accuracy/F1/confusion-matrix benchmarks on external labeled datasets (e.g., CIC-IDS2017) were not run in this environment and are therefore not claimed.

See [TESTING_REPORT.md](TESTING_REPORT.md) for the complete test matrix.

## 6. Security & Safety Considerations
- Metadata-only packet feature extraction avoids storing sensitive raw payloads.
- Simulation `REAL LOCAL` mode restricts targets to `localhost`, loopback, or RFC1918 private addresses (`HTTP 400` otherwise), with bounded `rate` (`1..500` PPS) and `duration` (`1..120` s).
- `.env` excluded from Git; no hardcoded secrets in source.
- Project-scoped `stop-all.ps1` avoids killing unrelated system Python/Node processes or Docker containers.

## 7. Known Limitations & Future Work
- **Limitations**: Host runs Python `3.14.6` (not `3.11`); pickled model shows a non-fatal sklearn `1.8.0`→`1.9.1` warning; live capture requires Admin PowerShell + Npcap; Kafka runs healthy as broker infrastructure while live FastAPI consumes Redis Pub/Sub.
- **Future Work**:
  1. Benchmark & retrain Isolation Forest on CIC-IDS2017 with full precision/recall/F1/confusion matrix reports.
  2. Consume Kafka topics or Redis Streams with consumer groups for crash-resilient replay.
  3. Add optional Linux/WSL eBPF collector and Apache Flink windowed aggregation profile.
  4. Add JWT authentication/RBAC for multi-user deployments and optional local Ollama incident summaries via FastAPI.
