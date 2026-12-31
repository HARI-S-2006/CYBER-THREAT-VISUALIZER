import React, { useState, useEffect, useCallback } from 'react'
import { useStore } from '../../hooks/useStore'

interface Scenario {
  id: string
  name: string
  category: string
  description: string
  protocol: string
  default_port: number
  threat_type: string
  is_baseline: boolean
}

interface SimulationStatus {
  status: string
  is_running: boolean
  scenario: string | null
  scenario_name: string | null
  elapsed_seconds: number
  config: {
    rate_pps: number
    duration_sec: number
    target_ip: string
  } | null
  metrics: {
    events_generated: number
    events_published: number
    events_failed: number
    threats_detected: number
  } | null
}

export function AttackSimulationLab() {
  const [scenarios, setScenarios] = useState<Record<string, Scenario[]>>({})
  const [activeCategory, setActiveCategory] = useState<string>('ddos')
  const [loading, setLoading] = useState(false)
  const [status, setStatus] = useState<SimulationStatus | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [target, setTarget] = useState('192.168.1.100')
  const [rate, setRate] = useState(20)
  const [duration, setDuration] = useState(30)

  // Fetch scenarios on mount
  useEffect(() => {
    fetchScenarios()
    pollStatus()
  }, [])

  // Poll simulation status
  const pollStatus = useCallback(async () => {
    try {
      const res = await fetch('http://localhost:8000/api/v1/simulator/status')
      if (res.ok) {
        const data = await res.json()
        setStatus(data)
      }
    } catch (e) {
      console.error('Failed to fetch simulation status:', e)
    }
  }, [])

  useEffect(() => {
    const interval = setInterval(pollStatus, 1000)
    return () => clearInterval(interval)
  }, [pollStatus])

  const fetchScenarios = async () => {
    try {
      const res = await fetch('http://localhost:8000/api/v1/simulator/scenarios')
      if (res.ok) {
        const data = await res.json()
        setScenarios(data.by_category)
      }
    } catch (e) {
      console.error('Failed to fetch scenarios:', e)
    }
  }

  const handleStart = async (scenarioId: string) => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const res = await fetch('http://localhost:8000/api/v1/simulator/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenario_id: scenarioId,
          rate_pps: rate,
          duration_sec: duration,
          target_ip: target,
        })
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }))
        setErrorMsg(err.detail || `Failed to start (HTTP ${res.status})`)
        return
      }
      pollStatus()
    } catch (e) {
      console.error(e)
      setErrorMsg('Backend unreachable on http://localhost:8000')
    } finally {
      setLoading(false)
    }
  }

  const handleStop = async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      await fetch('http://localhost:8000/api/v1/simulator/stop', { method: 'POST' })
      pollStatus()
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }

  const handleReset = async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      await fetch('http://localhost:8000/api/v1/simulator/reset', { method: 'POST' })
      pollStatus()
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }

  const categoryScenarios = scenarios[activeCategory] || []
  const categories = [
    { id: 'baseline', label: 'BASELINE', color: 'border-green-500' },
    { id: 'ddos', label: 'DDoS / FLOOD', color: 'border-cyan-500' },
    { id: 'portscan', label: 'PORT SCANNING', color: 'border-orange-500' },
    { id: 'bruteforce', label: 'BRUTE FORCE', color: 'border-red-500' },
    { id: 'anomaly', label: 'ANOMALY', color: 'border-purple-500' },
  ]

  const isRunning = status?.is_running ?? false
  const currentScenario = status?.scenario
  const elapsed = status?.elapsed_seconds ?? 0
  const metrics = status?.metrics

  return (
    <div className="flex-1 overflow-y-auto flex flex-col">
      {/* Header */}
      <div className="mb-4 border-b border-cyan-500/30 pb-2 text-center">
        <h3 className="text-cyan-400 font-bold font-mono text-lg tracking-widest">
          ATTACK SIMULATION LAB
        </h3>
        <span className="inline-block mt-1 px-2 py-0.5 text-[10px] font-mono rounded 
          bg-yellow-500/20 text-yellow-300 border border-yellow-500/40 animate-pulse">
          SIMULATION MODE - ISOLATED (NO EXTERNAL TRAFFIC)
        </span>
      </div>

      {errorMsg && (
        <div className="mb-3 p-2 text-[10px] font-mono text-red-300 bg-red-500/10 border border-red-500/40 rounded">
          {errorMsg}
        </div>
      )}

      <div className="space-y-4 flex-1">
        {/* Configuration Controls */}
        <div className="grid grid-cols-2 gap-4 p-4 bg-black/30 rounded border border-cyan-500/20">
          <div className="col-span-2">
            <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Target IP</label>
            <input 
              type="text" 
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              disabled={isRunning || loading}
              className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400 disabled:opacity-50"
            />
          </div>
          
          <div>
            <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Rate (1–100 PPS)</label>
            <input 
              type="number" 
              min={1}
              max={100}
              value={rate}
              onChange={(e) => setRate(Math.max(1, Math.min(100, Number(e.target.value) || 1)))}
              disabled={isRunning || loading}
              className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400 disabled:opacity-50"
            />
          </div>
          
          <div>
            <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Duration (1–60s)</label>
            <input 
              type="number" 
              min={1}
              max={60}
              value={duration}
              onChange={(e) => setDuration(Math.max(1, Math.min(60, Number(e.target.value) || 1)))}
              disabled={isRunning || loading}
              className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400 disabled:opacity-50"
            />
          </div>
        </div>

        {/* Category Tabs */}
        <div className="flex gap-2 overflow-x-auto pb-2 border-b border-cyan-900/50">
          {categories.map(cat => (
            <button
              key={cat.id}
              onClick={() => setActiveCategory(cat.id)}
              className={`px-3 py-1 text-xs font-mono border transition-colors whitespace-nowrap ${
                activeCategory === cat.id
                  ? `bg-${cat.color.replace('border-', '')}/20 text-${cat.color.replace('border-', '')}-400 border-${cat.color} shadow-[0_0_8px_rgba(0,0,0,0.3)]`
                  : 'bg-transparent text-gray-500 border-cyan-900 hover:text-cyan-400 hover:border-cyan-500/30'
              }`}
            >
              {cat.label}
            </button>
          ))}
        </div>

        {/* Scenarios */}
        <div className="space-y-4">
          {categoryScenarios.map(scenario => (
            <div key={scenario.id} className="p-3 bg-black/30 border border-cyan-500/20 rounded">
              <div className="flex items-start justify-between gap-4">
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-cyan-400 font-bold font-mono text-sm">{scenario.name}</span>
                    {scenario.is_baseline && (
                      <span className="px-1.5 py-0.5 text-[9px] font-mono rounded bg-green-500/20 text-green-400 border border-green-500/40">
                        BASELINE
                      </span>
                    )}
                    <span className="px-1.5 py-0.5 text-[9px] font-mono rounded bg-gray-800 text-gray-400 border border-gray-600">
                      {scenario.protocol}
                    </span>
                    <span className="px-1.5 py-0.5 text-[9px] font-mono rounded bg-gray-800 text-gray-400 border border-gray-600">
                      Port {scenario.default_port}
                    </span>
                  </div>
                  <p className="text-[11px] text-gray-400 mb-2">{scenario.description}</p>
                  <div className="flex items-center gap-2 text-[10px] text-gray-500">
                    <span>Threat Type: </span>
                    <span className="font-mono text-orange-400">{scenario.threat_type}</span>
                  </div>
                </div>
                <button
                  disabled={isRunning || loading || currentScenario === scenario.id}
                  onClick={() => handleStart(scenario.id)}
                  className={`px-3 py-1.5 text-xs font-mono font-bold border transition-colors whitespace-nowrap ${
                    currentScenario === scenario.id
                      ? 'bg-red-500/20 text-red-400 border-red-500/50 cursor-not-allowed'
                      : isRunning
                      ? 'bg-transparent text-gray-600 border-gray-800 cursor-not-allowed'
                      : 'bg-transparent text-cyan-400 border-cyan-500/30 hover:bg-cyan-500/10 cursor-pointer'
                  }`}
                >
                  {currentScenario === scenario.id ? 'RUNNING' : 'START'}
                </button>
              </div>
            </div>
          ))}
        </div>

        {/* Status Footer */}
        <div className="mt-4 border-t border-cyan-500/50 pt-4 bg-black/40 -mx-4 -mb-4 p-4">
          <h4 className="text-xs font-bold text-cyan-400 mb-2 font-mono">SIMULATION STATUS</h4>
          <div className="grid grid-cols-2 gap-y-1 text-xs font-mono mb-4">
            <span className="text-gray-500">Scenario</span>
            <span className={currentScenario ? 'text-red-400 font-bold' : 'text-gray-400'}>
              {status?.scenario_name || currentScenario ? currentScenario?.toUpperCase() : 'NONE'}
            </span>
            
            <span className="text-gray-500">State</span>
            <span className={isRunning ? 'text-green-400 animate-pulse' : 'text-gray-400'}>
              {isRunning ? 'RUNNING' : 'IDLE'}
            </span>
            
            <span className="text-gray-500">Target</span>
            <span className="text-gray-400">{target}</span>
            
            <span className="text-gray-500">Rate</span>
            <span className="text-cyan-400">{rate} PPS</span>
            
            <span className="text-gray-500">Elapsed</span>
            <span className="text-cyan-400">{elapsed.toFixed(1)}s / {duration}s</span>
            
            <span className="text-gray-500">Generated</span>
            <span className="text-cyan-400">{metrics?.events_generated ?? 0}</span>
            
            <span className="text-gray-500">Published</span>
            <span className="text-cyan-400">{metrics?.events_published ?? 0}</span>
            
            <span className="text-gray-500">Threats</span>
            <span className="text-red-400">{metrics?.threats_detected ?? 0}</span>
          </div>
          
          <div className="flex gap-2">
            <button
              disabled={!isRunning || loading}
              onClick={handleStop}
              className={`flex-1 py-2 text-xs font-mono font-bold border transition-colors ${
                isRunning
                  ? 'bg-red-500/20 text-red-400 border-red-500/50 hover:bg-red-500/30 cursor-pointer shadow-[0_0_15px_rgba(239,68,68,0.3)]'
                  : 'bg-transparent text-gray-600 border-gray-800 cursor-not-allowed'
              }`}
            >
              [ STOP ]
            </button>
            <button
              disabled={loading}
              onClick={handleReset}
              className="px-4 py-2 text-xs font-mono font-bold border border-cyan-500/40 text-cyan-300 hover:bg-cyan-500/10 transition-colors"
            >
              [ RESET ]
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}