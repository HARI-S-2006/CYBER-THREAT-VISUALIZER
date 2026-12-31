# Architecture Decisions (ADRs)

## ADR-001: Windows Packet Capture via Npcap + Scapy (Not Native eBPF)
- **Decision**: Use Npcap + Scapy (`backend/sniffer/packet_sniffer.py`) as the primary Windows 11 live capture path, keeping `backend/capture/ebpf/packet_filter.c` as an optional Linux/WSL research path.
- **Rationale**: Windows does not natively run BCC/libbpf Linux eBPF XDP programs. Scapy + Npcap enumerates real Windows adapters (`--list-interfaces`) reliably when run as Administrator.

## ADR-002: Redis Pub/Sub for Low-Latency Fan-Out + Kafka Ready in Docker
- **Decision**: Run Redis 7 (`:6379`), Zookeeper 7.5 (`:2181`), and Kafka 7.5 (`:9092`) via Docker Compose with real healthchecks. FastAPI consumes Redis Pub/Sub for low-latency WebSocket fan-out while writing detected threats to Redis Streams (`network:threats`). Kafka is health-checked and ready for durable multi-consumer expansion.
- **Rationale**: Avoids redundant double-consumption in the local single-node demo while preserving clean horizontal expansion semantics. Redis Pub/Sub is explicitly documented as non-durable for disconnected subscribers.

## ADR-003: Separation of Anomaly Detection & Threat Classification
- **Decision**: Pair `IsolationForest` (unsupervised outlier scoring) with deterministic heuristic rules (`_classify_threat()`).
- **Rationale**: An outlier score alone cannot identify whether traffic is a SYN flood or port scan. Rules provide interpretable labels; the ML model flags statistical deviation.

## ADR-004: Authoritative Python Virtual Environment (`backend\.venv`)
- **Decision**: Standardize all backend, sniffer, and pytest execution on `backend\.venv\Scripts\python.exe`.
- **Fact Recorded**: Host has Python `3.14.6` (`C:\Python314\python.exe`); Python `3.11` is not installed. `backend\.venv` (`3.14.6`) runs all project dependencies cleanly.

## ADR-005: Strict 4-Window Windows Startup Orchestration
- **Decision**: `scripts/start-all.ps1` launches `start-infrastructure.ps1` → `start-backend.ps1` → `start-sniffer.ps1` → `start-frontend.ps1` with `-NoExit` and real readiness probes (Docker healthchecks, `/health`, HTTP `:3000`).
- **Rationale**: Guarantees Window 1 is always the Docker Infrastructure Monitor and prevents race conditions or silent startup failures.
