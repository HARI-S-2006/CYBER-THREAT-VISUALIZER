import { useEffect, useState } from 'react'

interface Scenario {
  id: string
  name: string
  description: string
  protocol: string
  expected_severity: string
}

interface SimulatorStatus {
  running: boolean
  source_mode: string
  scenario: string | null
  rate: number
  duration: number
  elapsed_seconds: number
  generated_events: number
  processed_events: number
  threats_detected: number
  last_detection: {
    threat_type: string
    threat_level: string
    threat_score: number
    detection_source: string
    detection_reasons: string[]
    src_ip: string
    dst_ip: string
    dst_port: number
  } | null
  last_error: string | null
  recent_logs: string[]
}

const API_BASE = 'http://localhost:8000/api/v1/simulator'

export function SimulationLabView() {
  const [scenarios, setScenarios] = useState<Scenario[]>([])
  const [selected, setSelected] = useState<string>('syn_flood')
  const [rate, setRate] = useState<number>(20)
  const [duration, setDuration] = useState<number>(20)
  const [status, setStatus] = useState<SimulatorStatus | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const loadStatus = async () => {
    try {
      const res = await fetch(`${API_BASE}/status`)
      if (res.ok) setStatus(await res.json())
    } catch {
      // Backend offline handled visibly
    }
  }

  useEffect(() => {
    fetch(`${API_BASE}/scenarios`)
      .then((r) => r.json())
      .then((d) => {
        if (Array.isArray(d.scenarios)) setScenarios(d.scenarios)
      })
      .catch(() => setErrorMsg('Cannot reach simulator API on http://localhost:8000'))
    loadStatus()
    const timer = setInterval(loadStatus, 1000)
    return () => clearInterval(timer)
  }, [])

  const handleStart = async () => {
    setBusy(true)
    setErrorMsg(null)
    try {
      const res = await fetch(`${API_BASE}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenario: selected,
          rate: Math.max(1, Math.min(100, rate)),
          duration: Math.max(1, Math.min(60, duration)),
        }),
      })
      const body = await res.json().catch(() => ({}))
      if (!res.ok) {
        setErrorMsg(body.detail || `HTTP ${res.status}`)
      } else {
        setStatus(body)
      }
    } catch {
      setErrorMsg('Backend unreachable on http://localhost:8000')
    } finally {
      setBusy(false)
    }
  }

  const handleStop = async () => {
    setBusy(true)
    setErrorMsg(null)
    try {
      const res = await fetch(`${API_BASE}/stop`, { method: 'POST' })
      if (res.ok) setStatus(await res.json())
    } finally {
      setBusy(false)
    }
  }

  const handleReset = async () => {
    setBusy(true)
    setErrorMsg(null)
    try {
      const res = await fetch(`${API_BASE}/reset`, { method: 'POST' })
      if (res.ok) setStatus(await res.json())
      setRate(20)
      setDuration(20)
    } finally {
      setBusy(false)
    }
  }

  const activeScenario = scenarios.find((s) => s.id === selected)

  return (
    <div className="flex-1 overflow-y-auto p-4 space-y-4">
      <div className="panel p-4 flex flex-wrap items-center justify-between gap-3 border-yellow-500/40">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="font-mono text-lg font-bold text-cyber-primary tracking-wider">ATTACK SIMULATION LAB</h2>
            <span className="px-2 py-0.5 text-[11px] font-mono font-bold rounded bg-yellow-500/20 text-yellow-300 border border-yellow-500/50">
              SIMULATION MODE
            </span>
          </div>
          <p className="text-xs text-cyber-textDim mt-1">
            Isolated in-process synthetic events analyzed by the real backend ML + rule pipeline. No packets leave this process.
          </p>
        </div>
        <div className="text-right font-mono text-xs">
          <div className="text-cyber-textDim">SERVER SAFETY LIMITS</div>
          <div className="text-cyan-300">Max 100 evt/s • Max 60s</div>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 text-xs font-mono text-red-300 bg-red-500/10 border border-red-500/40 rounded">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Scenario Picker */}
        <div className="panel p-4 space-y-3">
          <h3 className="panel-title">1. SELECT SCENARIO</h3>
          <div className="space-y-2">
            {scenarios.map((s) => (
              <button
                key={s.id}
                onClick={() => setSelected(s.id)}
                disabled={status?.running}
                className={`w-full text-left p-3 rounded border transition-colors ${
                  selected === s.id
                    ? 'border-cyan-400 bg-cyan-500/10'
                    : 'border-cyber-panelBorder hover:border-cyan-500/40'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-cyber-text">{s.name}</span>
                  <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                    s.expected_severity === 'CRITICAL' ? 'bg-red-500/20 text-red-400' :
                    s.expected_severity === 'HIGH' ? 'bg-orange-500/20 text-orange-300' :
                    'bg-green-500/20 text-green-300'
                  }`}>
                    {s.expected_severity}
                  </span>
                </div>
                <p className="text-[11px] text-cyber-textDim mt-1">{s.description}</p>
              </button>
            ))}
          </div>
        </div>

        {/* Controls */}
        <div className="panel p-4 space-y-4">
          <h3 className="panel-title">2. CONFIGURE & CONTROL</h3>
          <div>
            <label className="block text-[11px] font-mono text-cyber-textDim mb-1">
              Event Rate: <span className="text-cyan-300">{rate} evt/s</span> (1–100)
            </label>
            <input
              type="range"
              min={1}
              max={100}
              value={rate}
              disabled={status?.running}
              onChange={(e) => setRate(Number(e.target.value))}
              className="w-full accent-cyber-primary"
            />
          </div>
          <div>
            <label className="block text-[11px] font-mono text-cyber-textDim mb-1">
              Duration: <span className="text-cyan-300">{duration} s</span> (1–60)
            </label>
            <input
              type="range"
              min={1}
              max={60}
              value={duration}
              disabled={status?.running}
              onChange={(e) => setDuration(Number(e.target.value))}
              className="w-full accent-cyber-primary"
            />
          </div>
          {activeScenario && (
            <div className="p-2 bg-black/40 rounded border border-cyber-panelBorder text-[11px] font-mono text-cyber-textDim">
              Selected: <span className="text-cyan-300">{activeScenario.name}</span> ({activeScenario.protocol})
            </div>
          )}
          <div className="flex flex-col gap-2 pt-2">
            <button onClick={handleStart} disabled={busy || status?.running} className="btn-primary text-xs">
              START SIMULATION
            </button>
            <div className="grid grid-cols-2 gap-2">
              <button onClick={handleStop} disabled={busy || !status?.running} className="btn-danger text-xs">
                STOP SIMULATION
              </button>
              <button onClick={handleReset} disabled={busy} className="btn-ghost text-xs">
                RESET
              </button>
            </div>
          </div>
        </div>

        {/* Live Telemetry */}
        <div className="panel p-4 space-y-3">
          <h3 className="panel-title">3. LIVE DETECTION TELEMETRY</h3>
          <div className="grid grid-cols-2 gap-2 text-xs font-mono">
            <div className="p-2 bg-black/40 rounded border border-cyber-panelBorder">
              <div className="text-[10px] text-cyber-textDim">STATUS</div>
              <div className={status?.running ? 'text-green-400 font-bold' : 'text-gray-400'}>
                {status?.running ? 'RUNNING' : 'IDLE'}
              </div>
            </div>
            <div className="p-2 bg-black/40 rounded border border-cyber-panelBorder">
              <div className="text-[10px] text-cyber-textDim">ELAPSED</div>
              <div className="text-cyan-300">{status?.elapsed_seconds?.toFixed(1) ?? '0.0'}s / {status?.duration ?? duration}s</div>
            </div>
            <div className="p-2 bg-black/40 rounded border border-cyber-panelBorder">
              <div className="text-[10px] text-cyber-textDim">GENERATED</div>
              <div className="text-cyber-primary">{status?.generated_events ?? 0}</div>
            </div>
            <div className="p-2 bg-black/40 rounded border border-cyber-panelBorder">
              <div className="text-[10px] text-cyber-textDim">PROCESSED</div>
              <div className="text-cyber-secondary">{status?.processed_events ?? 0}</div>
            </div>
            <div className="p-2 bg-black/40 rounded border border-cyber-panelBorder col-span-2">
              <div className="text-[10px] text-cyber-textDim">THREATS DETECTED</div>
              <div className="text-lg font-bold text-cyber-danger">{status?.threats_detected ?? 0}</div>
            </div>
          </div>

          {status?.last_detection && (
            <div className="p-3 bg-red-500/10 border border-red-500/40 rounded text-[11px] font-mono space-y-1">
              <div className="text-red-400 font-bold">
                [{status.last_detection.threat_level}] {status.last_detection.threat_type} ({(status.last_detection.threat_score * 100).toFixed(0)}%)
              </div>
              <div className="text-cyber-text">
                {status.last_detection.src_ip} → {status.last_detection.dst_ip}:{status.last_detection.dst_port}
              </div>
              <div className="text-cyber-textDim">Source: {status.last_detection.detection_source}</div>
              <ul className="list-disc list-inside text-cyber-textDim pt-1">
                {status.last_detection.detection_reasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>

      {/* Simulation Log */}
      <div className="panel p-4">
        <h3 className="panel-title mb-2">SIMULATION LOG</h3>
        <div className="bg-black/60 border border-cyber-panelBorder rounded p-3 h-40 overflow-y-auto font-mono text-xs space-y-1">
          {!status?.recent_logs?.length ? (
            <div className="text-cyber-textDim">No simulation logs yet. Select a scenario and press START SIMULATION.</div>
          ) : (
            status.recent_logs.map((line, i) => (
              <div key={i} className={line.includes('ERROR') ? 'text-red-400' : line.includes('HIGH') || line.includes('CRITICAL') ? 'text-orange-300' : 'text-cyber-primary'}>
                {line}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
