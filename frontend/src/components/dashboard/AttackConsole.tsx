import React, { useState, useEffect } from 'react'
import { useStore } from '../../hooks/useStore'

export function AttackConsole() {
  const [loading, setLoading] = useState(false)
  const [activeAttack, setActiveAttack] = useState<string | null>(null)
  const [activeCategory, setActiveCategory] = useState<string | null>(null)
  
  // Form State
  const [target, setTarget] = useState('127.0.0.1')
  const [mode, setMode] = useState('SYNTHETIC')
  const [rate, setRate] = useState(500)
  const [duration, setDuration] = useState(30)
  
  // Status State
  const [elapsed, setElapsed] = useState(0)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  useEffect(() => {
    let interval: ReturnType<typeof setInterval> | undefined
    if (activeAttack) {
      interval = setInterval(() => {
        setElapsed(prev => {
          if (prev + 1 >= duration) {
            setActiveAttack(null)
            setActiveCategory(null)
            return 0
          }
          return prev + 1
        })
      }, 1000)
    } else {
      setElapsed(0)
    }
    return () => {
      if (interval) clearInterval(interval)
    }
  }, [activeAttack, duration])

  const handleAttack = async (category: string, type: string) => {
    setLoading(true)
    try {
      if (activeAttack) {
        // Stop attack
        await fetch('http://localhost:8000/api/v1/simulation/stop', { method: 'POST' })
        setActiveAttack(null)
        setActiveCategory(null)
        if (activeAttack !== type) {
          // If a different attack was clicked, start it after stopping the previous one
          await startSimulation(category, type)
        }
      } else {
        // Start attack
        await startSimulation(category, type)
      }
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }
  
  const startSimulation = async (category: string, type: string) => {
    setErrorMsg(null)
    const safeRate = Math.max(1, Math.min(500, rate))
    const safeDuration = Math.max(1, Math.min(120, duration))
    try {
      const res = await fetch('http://localhost:8000/api/v1/simulation/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          attack_category: category, 
          attack_type: type, 
          target, 
          rate: safeRate, 
          duration: safeDuration, 
          mode 
        })
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }))
        setErrorMsg(err.detail || `Failed to start (HTTP ${res.status})`)
        return
      }
      setRate(safeRate)
      setDuration(safeDuration)
      setActiveAttack(type)
      setActiveCategory(category)
      setElapsed(0)
    } catch (e) {
      console.error("Failed to start simulation", e)
      setErrorMsg("Backend unreachable on http://localhost:8000")
    }
  }

  const handleStop = async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      await fetch('http://localhost:8000/api/v1/simulation/stop', { method: 'POST' })
      setActiveAttack(null)
      setActiveCategory(null)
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
      await fetch('http://localhost:8000/api/v1/simulation/reset', { method: 'POST' })
      setActiveAttack(null)
      setActiveCategory(null)
      setElapsed(0)
      setTarget('127.0.0.1')
      setMode('SYNTHETIC')
      setRate(50)
      setDuration(30)
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }

  const ButtonGroup = ({ category, attacks }: { category: string, attacks: string[] }) => (
    <div className="flex flex-wrap gap-2">
      {attacks.map(type => (
        <button
          key={type}
          disabled={loading}
          onClick={() => handleAttack(category, type.toLowerCase())}
          className={`px-2 py-1 text-xs font-mono border transition-colors ${
            activeCategory === category && activeAttack === type.toLowerCase()
              ? 'bg-red-500/20 text-red-400 border-red-500/50 shadow-[0_0_10px_rgba(239,68,68,0.2)]'
              : 'bg-transparent text-cyan-400 border-cyan-500/30 hover:bg-cyan-500/10'
          }`}
        >
          {type}
        </button>
      ))}
    </div>
  )

  return (
    <div className="flex-1 overflow-y-auto flex flex-col">
      <div className="mb-4 border-b border-cyan-500/30 pb-2 text-center">
        <h3 className="text-cyan-400 font-bold font-mono text-lg tracking-widest">
          ATTACK SIMULATION LAB
        </h3>
        <span className="inline-block mt-1 px-2 py-0.5 text-[10px] font-mono rounded bg-yellow-500/20 text-yellow-300 border border-yellow-500/40">
          {mode === 'SYNTHETIC' ? 'SIMULATION MODE (SAFE)' : 'LOCAL LAB ONLY (LOOPBACK/RFC1918)'}
        </span>
      </div>
      {errorMsg && (
        <div className="mb-3 p-2 text-[10px] font-mono text-red-300 bg-red-500/10 border border-red-500/40 rounded">
          {errorMsg}
        </div>
      )}
      
      <div className="space-y-4 flex-1">
        {/* Controls */}
        <div className="grid grid-cols-2 gap-4">
          <div className="col-span-2">
            <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Target</label>
            <input 
              type="text" 
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400"
            />
          </div>
          
          <div className="col-span-2">
            <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Mode</label>
            <div className="flex gap-2">
              <button 
                onClick={() => setMode('SYNTHETIC')}
                className={`flex-1 py-1 text-xs font-mono border ${mode === 'SYNTHETIC' ? 'bg-cyan-500/20 border-cyan-400 text-cyan-300' : 'border-cyan-900 text-gray-500'}`}
              >
                SYNTHETIC
              </button>
              <button 
                onClick={() => setMode('REAL LOCAL')}
                className={`flex-1 py-1 text-xs font-mono border ${mode === 'REAL LOCAL' ? 'bg-orange-500/20 border-orange-400 text-orange-300' : 'border-cyan-900 text-gray-500'}`}
              >
                REAL LOCAL
              </button>
            </div>
            {mode === 'REAL LOCAL' && (
              <p className="text-[9px] text-orange-400 mt-1 italic">Warning: Use only on authorized local networks.</p>
            )}
          </div>

          <div>
            <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Rate (1–500 PPS)</label>
            <input 
              type="number" 
              min={1}
              max={500}
              value={rate}
              onChange={(e) => setRate(Math.max(1, Math.min(500, Number(e.target.value) || 1)))}
              className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400"
            />
          </div>
          
          <div>
            <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Duration (1–120s)</label>
            <input 
              type="number" 
              min={1}
              max={120}
              value={duration}
              onChange={(e) => setDuration(Math.max(1, Math.min(120, Number(e.target.value) || 1)))}
              className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400"
            />
          </div>
        </div>

        <div className="border-t border-cyan-900/50 my-2"></div>

        {/* Categories */}
        <div>
          <label className="block text-[10px] text-cyber-textDim uppercase tracking-widest mb-2 border-l-2 border-cyan-500 pl-2">DDoS / FLOOD</label>
          <ButtonGroup category="ddos" attacks={['SYN', 'UDP', 'ICMP']} />
        </div>

        <div>
          <label className="block text-[10px] text-cyber-textDim uppercase tracking-widest mb-2 border-l-2 border-orange-500 pl-2 mt-4">PORT SCANNING</label>
          <ButtonGroup category="portscan" attacks={['SYN', 'CONNECT', 'UDP', 'XMAS', 'FIN', 'NULL']} />
        </div>

        <div>
          <label className="block text-[10px] text-cyber-textDim uppercase tracking-widest mb-2 border-l-2 border-red-500 pl-2 mt-4">BRUTE FORCE</label>
          <ButtonGroup category="bruteforce" attacks={['SSH', 'FTP', 'RDP', 'MYSQL', 'POSTGRES', 'REDIS', 'MONGODB']} />
        </div>
        
        <div>
          <label className="block text-[10px] text-cyber-textDim uppercase tracking-widest mb-2 border-l-2 border-green-500 pl-2 mt-4">BASELINE</label>
          <ButtonGroup category="ddos" attacks={['NORMAL']} />
        </div>
      </div>

      {/* Status Footer */}
      <div className="mt-4 border-t border-cyan-500/50 pt-4 bg-black/40 -mx-4 -mb-4 p-4">
        <h4 className="text-xs font-bold text-cyan-400 mb-2 font-mono">SIMULATION STATUS</h4>
        <div className="grid grid-cols-2 gap-y-1 text-xs font-mono">
          <span className="text-gray-500">Attack</span>
          <span className={activeAttack ? 'text-red-400 font-bold' : 'text-gray-400'}>{activeAttack ? activeAttack.toUpperCase() : 'NONE'}</span>
          
          <span className="text-gray-500">Mode</span>
          <span className="text-gray-400">{mode}</span>
          
          <span className="text-gray-500">Target</span>
          <span className="text-gray-400">{target}</span>
          
          <span className="text-gray-500">State</span>
          <span className={activeAttack ? 'text-green-400 animate-pulse' : 'text-gray-400'}>{activeAttack ? 'RUNNING' : 'IDLE'}</span>
          
          <span className="text-gray-500">Elapsed</span>
          <span className="text-cyan-400">{elapsed}s</span>
        </div>
        
        <div className="flex gap-2 mt-4">
          <button
            disabled={!activeAttack || loading}
            onClick={handleStop}
            className={`flex-1 py-2 text-xs font-mono font-bold border transition-colors ${
              activeAttack
                ? 'bg-red-500/20 text-red-400 border-red-500/50 hover:bg-red-500/30 cursor-pointer shadow-[0_0_15px_rgba(239,68,68,0.3)]'
                : 'bg-transparent text-gray-600 border-gray-800 cursor-not-allowed'
            }`}
          >
            [ STOP ]
          </button>
          <button
            disabled={loading}
            onClick={handleReset}
            className="px-3 py-2 text-xs font-mono font-bold border border-cyan-500/40 text-cyan-300 hover:bg-cyan-500/10 transition-colors"
          >
            [ RESET ]
          </button>
        </div>
      </div>
    </div>
  )
}
