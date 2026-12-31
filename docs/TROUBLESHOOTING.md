# Troubleshooting & Redis CLI Guide

## Redis CLI (via Docker — No Extra Install Needed)
```powershell
# Verify Redis
docker compose exec redis redis-cli ping          # Expected: PONG

# Inspect server info and active channels
docker compose exec redis redis-cli INFO server
docker compose exec redis redis-cli PUBSUB CHANNELS

# Watch live events (Ctrl+C to stop)
docker compose exec redis redis-cli PSUBSCRIBE "network:*"
docker compose exec redis redis-cli MONITOR

# Inspect Redis Streams (if entries were written)
docker compose exec redis redis-cli XLEN network:threats
docker compose exec redis redis-cli XRANGE network:threats - + COUNT 5
```
*(Windows native `C:\Program Files\Redis\redis-cli.exe -h 127.0.0.1 -p 6379 ping` is also installed on this host.)*

## Common Issues
1. **`pytest` fails when run globally**: Use the project venv interpreter:
   ```powershell
   .\backend\.venv\Scripts\python.exe -m pytest tests\test_components.py -v
   ```
2. **Packet Sniffer shows `[WARN]` in health check**: Run PowerShell **as Administrator** and ensure Npcap is installed with **WinPcap API-compatible Mode**. List adapters with:
   ```powershell
   $env:PYTHONPATH = "$PWD"
   .\backend\.venv\Scripts\python.exe -m backend.sniffer.packet_sniffer --list-interfaces
   ```
3. **Docker daemon not running**: Launch Docker Desktop, wait until ready, then re-run `.\scripts\start-all.ps1`.
4. **Git push prompt fails in non-interactive shells**: Run `git push -u cyber-threat-visualizer main` in your interactive PowerShell window and complete Git Credential Manager sign-in.
5. **Sklearn `InconsistentVersionWarning`**: Non-fatal warning because the saved model was pickled on `1.8.0` and loaded on `1.9.1`.
