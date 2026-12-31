# Real-Time Cybersecurity Command Center - Implementation Plan

## Overview
Implement a professional interactive cybersecurity command center with live device monitoring, synthetic attack simulations, unified detection pipeline, and real-time visualization.

## Phase 1: Backend Core Infrastructure

### 1.1 Enhanced Packet Sniffer (Live Device Monitoring)
- [ ] Network interface discovery API endpoint
- [ ] Interface selection and validation
- [ ] Live capture status tracking
- [ ] Redis publishing with source_mode = "LIVE_CAPTURE"
- [ ] Packet metadata extraction (TCP/UDP/ICMP, IPs, ports, size, timestamp)
- [ ] Capture error handling and reporting
- [ ] Clear live mode indicator (no silent fallback)

### 1.2 In-Process Simulation Engine
- [ ] Create `backend/simulation/engine.py` - isolated simulation service
- [ ] Scenarios: Normal, SYN Flood, Port Scan, UDP Anomaly, High-Volume
- [ ] Safety limits: 20 pps default, 100 pps max, 60s max duration
- [ ] Server-side enforcement with automatic stop
- [ ] Source_mode = "SIMULATION" for all synthetic events
- [ ] Start/stop/reset controls with duplicate prevention

### 1.3 Unified Detection Pipeline
- [ ] Feature extraction for both live and synthetic events
- [ ] Time-window aggregation
- [ ] Isolation Forest inference
- [ ] Explainable detection rules with reason generation
- [ ] Event source labels preserved (LIVE_CAPTURE vs SIMULATION)

### 1.4 API Endpoints
- [ ] `GET /api/v1/simulator/scenarios` - List available scenarios
- [ ] `POST /api/v1/simulator/start` - Start simulation with validation
- [ ] `POST /api/v1/simulator/stop` - Stop simulation
- [ ] `POST /api/v1/simulator/reset` - Reset simulation state
- [ ] `GET /api/v1/simulator/status` - Current simulation status
- [ ] `GET /api/v1/interfaces` - List network interfaces
- [ ] `POST /api/v1/interfaces/select` - Select capture interface
- [ ] `GET /api/v1/capture/status` - Live capture status
- [ ] Enhanced existing endpoints with proper validation

### 1.5 WebSocket Enhancements
- [ ] Heartbeat/ping-pong for connection health
- [ ] Automatic reconnection with exponential backoff
- [ ] Duplicate event protection
- [ ] Bounded event queues (1000 max)
- [ ] Clean shutdown handling

## Phase 2: Frontend Dashboard

### 2.1 Attack Simulation Lab Page
- [ ] Scenario selector with visual cards
- [ ] Duration selector (1-60s)
- [ ] Event-rate selector (1-100 pps)
- [ ] START/STOP/RESET buttons
- [ ] Current scenario display
- [ ] Elapsed time counter
- [ ] Generated/processed event counts
- [ ] Detection results display
- [ ] Simulation status badge (unmistakable "SIMULATION" badge)

### 2.2 Live Network View
- [ ] Interface selection dropdown
- [ ] Live capture status indicator
- [ ] Real-time packet metadata table
- [ ] Packet rate counter
- [ ] Protocol distribution
- [ ] Clear "LIVE" badge

### 2.3 Visualization Updates
- [ ] 3D globe arcs from backend events
- [ ] Source/destination markers
- [ ] Network event logs
- [ ] Packet counters
- [ ] Protocol distribution
- [ ] Threat matrix updates
- [ ] Severity cards
- [ ] Red alert notifications
- [ ] Globe color controlled by classified events (not button clicks)

### 2.4 Real-Time Reliability
- [ ] WebSocket reconnection with visual indicator
- [ ] Bounded frontend history (5000 events max)
- [ ] Dashboard never goes blank on disconnect
- [ ] Error reporting to user

## Phase 3: Integration & Testing

### 3.1 Component Tests
- [ ] Live interface discovery
- [ ] Live packet parser
- [ ] Normal event processing
- [ ] SYN simulation detection
- [ ] Port scan simulation detection
- [ ] UDP simulation detection
- [ ] High-volume simulation detection
- [ ] Rate limit enforcement
- [ ] Duration limit enforcement
- [ ] Duplicate start prevention
- [ ] Stop functionality
- [ ] Reset functionality
- [ ] WebSocket propagation
- [ ] Globe event update
- [ ] Threat matrix update
- [ ] Red alert trigger
- [ ] Browser rendering
- [ ] Backend shutdown handling
- [ ] Simulator restart

### 3.2 End-to-End Demo Test
- [ ] Run `scripts/start-all.ps1`
- [ ] Open 4 terminals in order
- [ ] Open http://localhost:3000
- [ ] Confirm live interface monitoring
- [ ] Confirm normal packets arriving
- [ ] Navigate to ATTACK SIMULATION LAB
- [ ] Select SYN FLOOD PATTERN
- [ ] Select 20s / 20 pps
- [ ] Press START SIMULATION
- [ ] Watch backend detection results
- [ ] Observe red globe arc, terminal log, alert
- [ ] Press STOP
- [ ] Verify simulation stops generating events

## Phase 4: Documentation
- [ ] Update `docs/IMPLEMENTATION_PROGRESS.md`
- [ ] Update `docs/TESTING_REPORT.md`
- [ ] Update `docs/API_DOCUMENTATION.md`

## File Structure Changes

### New Files
```
backend/
├── simulation/
│   ├── __init__.py
│   ├── engine.py          # In-process simulation engine
│   ├── scenarios.py       # Attack scenario definitions
│   └── safety.py          # Safety limit enforcement
├── api/
│   ├── simulator.py       # New simulator API endpoints
│   └── interfaces.py      # Network interface API endpoints
├── sniffer/
│   └── interface_manager.py  # Interface discovery/selection
```

### Modified Files
```
backend/
├── api/
│   ├── main.py            # Add new routers, lifespan updates
│   ├── websocket.py       # Heartbeat, reconnection, queues
│   └── routes.py          # Add interface/capture endpoints
├── ml/
│   └── model.py           # Ensure detection reasons generated
├── config.py              # Add simulator safety limits

frontend/
├── src/
│   ├── components/
│   │   ├── dashboard/
│   │   │   ├── AttackSimulationLab.tsx  # New page
│   │   │   └── LiveNetworkView.tsx      # New page
│   │   └── ui/
│   │       └── SimulationBadge.tsx      # New component
│   ├── hooks/
│   │   ├── useSimulator.ts              # New hook
│   │   └── useLiveCapture.ts            # New hook
│   └── pages/
│       └── SimulationLab.tsx            # New page route
```

## Safety Requirements
- ✅ No external packet transmission
- ✅ Server-side rate/duration limits
- ✅ Loopback/RFC1918 target validation
- ✅ Automatic stop on limits exceeded
- ✅ Source mode labels never mixed
- ✅ ML model readiness honestly reported
- ✅ Admin privileges checked for live capture