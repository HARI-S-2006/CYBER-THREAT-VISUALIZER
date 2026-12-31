# Attack Simulation Lab — Safety & Usage Guide

## Safety Guardrails
- **SYNTHETIC mode (default)**: Uses `backend/scripts/mock_ddos_redis.py` to publish clearly tagged synthetic events (`source_mode: "SYNTHETIC"`) directly to local Redis (`localhost:6379`). No real network packets are transmitted.
- **REAL LOCAL mode**: Enforces `_is_safe_lab_target()` in `backend/api/simulation.py`, permitting **only** `localhost`, loopback (`127.0.0.0/8`), or RFC1918 private addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). External targets return `HTTP 400`.
- **Rate & Duration Caps**: Pydantic validates `rate` in `1..500` PPS and `duration` in `1..120` seconds (invalid values return `HTTP 422`).
- **Baseline Separation**: `NORMAL` baseline traffic sets `is_baseline: true` and never emits synthetic threat alerts.

## Supported Scenarios (`SYNTHETIC`)
- **DDoS / Flood**: `syn`, `udp`, `icmp`
- **Port Scanning**: `syn`, `connect`, `udp`, `xmas`, `fin`, `null`
- **Brute Force**: `ssh`, `ftp`, `rdp`, `mysql`, `postgres`, `redis`, `mongodb`
- **Baseline**: `normal` (streams `packet` and `stats` only; zero `threat` events)

## CLI Example
```powershell
cd C:\Users\shari\cyber-threat-visualizer
$env:PYTHONPATH = "$PWD"
.\backend\.venv\Scripts\python.exe backend\scripts\mock_ddos_redis.py --type syn --rate 20 --duration 15
```
