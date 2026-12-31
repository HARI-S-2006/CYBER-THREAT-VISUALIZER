import React, { useState, useEffect, useCallback } from 'react'
import { useStore } from '../../hooks/useStore'

interface InterfaceInfo {
  name: string
  description: string
  ip: string
  is_loopback: boolean
  is_up: boolean
  mac?: string
}

interface CaptureStatus {
  running: boolean
  interface: string | null
  bpf_filter: string | null
  packets_captured: number
  features_extracted: number
  errors: number
  uptime_seconds: number
}

export function LiveNetworkView() {
  const [interfaces, setInterfaces] = useState<InterfaceInfo[]>([])
  const [selectedInterface, setSelectedInterface] = useState<string>('')
  const [bpfFilter, setBpfFilter] = useState('ip')
  const [captureStatus, setCaptureStatus] = useState<CaptureStatus>({
    running: false,
    interface: null,
    bpf_filter: 'ip',
    packets_captured: 0,
    features_extracted: 0,
    errors: 0,
    uptime_seconds: 0,
  })
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [livePackets, setLivePackets] = useState<any[]>([])
  const { packets } = useStore()

  // Fetch interfaces on mount
  useEffect(() => {
    fetchInterfaces()
    pollStatus()
  }, [])

  const pollStatus = useCallback(async () => {
    try {
      const res = await fetch('http://localhost:8000/api/v1/interfaces/capture/status')
      if (res.ok) {
        const data = await res.json()
        setCaptureStatus(data)
        setSelectedInterface(data.interface || '')
        setBpfFilter(data.bpf_filter || 'ip')
      }
    } catch (e) {
      console.error('Failed to fetch capture status:', e)
    }
  }, [])

  useEffect(() => {
    const interval = setInterval(pollStatus, 2000)
    return () => clearInterval(interval)
  }, [pollStatus])

  const fetchInterfaces = async () => {
    try {
      const res = await fetch('http://localhost:8000/api/v1/interfaces')
      if (res.ok) {
        const data = await res.json()
        setInterfaces(data.interfaces)
        if (data.selected && !selectedInterface) {
          setSelectedInterface(data.selected)
        }
      }
    } catch (e) {
      console.error('Failed to fetch interfaces:', e)
    }
  }

  const handleSelectInterface = async () => {
    if (!selectedInterface) {
      setErrorMsg('Please select an interface')
      return
    }
    setLoading(true)
    setErrorMsg(null)
    try {
      const res = await fetch('http://localhost:8000/api/v1/interfaces/select', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          interface: selectedInterface,
          bpf_filter: bpfFilter,
        })
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }))
        setErrorMsg(err.detail || 'Failed to select interface')
      } else {
        pollStatus()
      }
    } catch (e) {
      console.error(e)
      setErrorMsg('Failed to select interface')
    } finally {
      setLoading(false)
    }
  }

  const handleStartCapture = async () => {
    if (!selectedInterface) {
      setErrorMsg('Please select an interface first')
      return
    }
    setLoading(true)
    setErrorMsg(null)
    try {
      const res = await fetch('http://localhost:8000/api/v1/interfaces/capture/start', {
        method: 'POST',
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }))
        setErrorMsg(err.detail || 'Failed to start capture')
      } else {
        pollStatus()
      }
    } catch (e) {
      console.error(e)
      setErrorMsg('Failed to start capture')
    } finally {
      setLoading(false)
    }
  }

  const handleStopCapture = async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      await fetch('http://localhost:8000/api/v1/interfaces/capture/stop', { method: 'POST' })
      pollStatus()
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }

  // Merge live packets from WebSocket with store
  const allPackets = [...livePackets, ...packets.slice(0, 50)].slice(0, 100)

  const protocolColors: Record<string, string> = {
    TCP: 'text-cyan-400',
    UDP: 'text-orange-400',
    ICMP: 'text-green-400',
  }

  return (
    <div className="flex-1 overflow-y-auto flex flex-col">
      {/* Header */}
      <div className="mb-4 border-b border-cyan-500/30 pb-2 text-center">
        <h3 className="text-cyan-400 font-bold font-mono text-lg tracking-widest">
          LIVE NETWORK MONITORING
        </h3>
        <span className="inline-block mt-1 px-2 py-0.5 text-[10px] font-mono rounded 
          bg-green-500/20 text-green-300 border border-green-500/40">
          LIVE CAPTURE - PASSIVE MONITORING
        </span>
      </div>

      {errorMsg && (
        <div className="mb-3 p-2 text-[10px] font-mono text-red-300 bg-red-500/10 border border-red-500/40 rounded">
          {errorMsg}
        </div>
      )}

      <div className="space-y-4 flex-1">
        {/* Interface Selection */}
        <div className="p-4 bg-black/30 rounded border border-cyan-500/20">
          <h4 className="text-xs font-bold text-cyan-400 mb-3 font-mono uppercase tracking-wider">
            NETWORK INTERFACE
          </h4>
          
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
            <div>
              <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">Interface</label>
              <select
                value={selectedInterface}
                onChange={(e) => setSelectedInterface(e.target.value)}
                disabled={captureStatus.running || loading}
                className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400 disabled:opacity-50"
              >
                <option value="">-- Select Interface --</option>
                {interfaces.map(iface => (
                  <option key={iface.name} value={iface.name}>
                    {iface.name} - {iface.ip} {iface.is_loopback ? '(loopback)' : ''}
                  </option>
                ))}
              </select>
            </div>
            
            <div>
              <label className="block text-[10px] text-cyber-textDim uppercase tracking-wider mb-1">BPF Filter</label>
              <input
                type="text"
                value={bpfFilter}
                onChange={(e) => setBpfFilter(e.target.value)}
                disabled={captureStatus.running || loading}
                className="w-full bg-black/50 border border-cyan-500/30 text-cyan-400 px-2 py-1 text-sm font-mono outline-none focus:border-cyan-400 disabled:opacity-50"
                placeholder="ip, tcp, udp, port 80, etc."
              />
            </div>
            
            <div className="flex items-end">
              <button
                onClick={handleSelectInterface}
                disabled={!selectedInterface || captureStatus.running || loading}
                className="w-full px-3 py-1.5 text-xs font-mono font-bold border transition-colors
                  bg-transparent text-cyan-400 border-cyan-500/30 hover:bg-cyan-500/10 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                SELECT INTERFACE
              </button>
            </div>
          </div>

          {/* Interface Details */}
          {selectedInterface && interfaces.find(i => i.name === selectedInterface) && (
            <div className="grid grid-cols-4 gap-2 text-[10px] font-mono">
              <div className="bg-black/50 p-2 rounded border border-cyan-900">
                <span className="text-gray-500">IP: </span>
                <span className="text-cyan-400">{interfaces.find(i => i.name === selectedInterface)?.ip}</span>
              </div>
              <div className="bg-black/50 p-2 rounded border border-cyan-900">
                <span className="text-gray-500">MAC: </span>
                <span className="text-gray-400">{interfaces.find(i => i.name === selectedInterface)?.mac || 'N/A'}</span>
              </div>
              <div className="bg-black/50 p-2 rounded border border-cyan-900">
                <span className="text-gray-500">Type: </span>
                <span className={interfaces.find(i => i.name === selectedInterface)?.is_loopback ? 'text-yellow-400' : 'text-green-400'}>
                  {interfaces.find(i => i.name === selectedInterface)?.is_loopback ? 'Loopback' : 'Physical'}
                </span>
              </div>
              <div className="bg-black/50 p-2 rounded border border-cyan-900">
                <span className="text-gray-500">Status: </span>
                <span className={interfaces.find(i => i.name === selectedInterface)?.is_up ? 'text-green-400' : 'text-red-400'}>
                  {interfaces.find(i => i.name === selectedInterface)?.is_up ? 'UP' : 'DOWN'}
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Capture Controls */}
        <div className="p-4 bg-black/30 rounded border border-cyan-500/20">
          <h4 className="text-xs font-bold text-cyan-400 mb-3 font-mono uppercase tracking-wider">
            PACKET CAPTURE
          </h4>
          
          <div className="grid grid-cols-2 gap-4 mb-4">
            <div className="bg-black/50 p-3 rounded border border-cyan-900">
              <div className="text-[10px] text-gray-500 mb-1">PACKETS CAPTURED</div>
              <div className="text-2xl font-mono font-bold text-cyan-400">{captureStatus.packets_captured}</div>
            </div>
            <div className="bg-black/50 p-3 rounded border border-cyan-900">
              <div className="text-[10px] text-gray-500 mb-1">FEATURES EXTRACTED</div>
              <div className="text-2xl font-mono font-bold text-orange-400">{captureStatus.features_extracted}</div>
            </div>
            <div className="bg-black/50 p-3 rounded border border-cyan-900">
              <div className="text-[10px] text-gray-500 mb-1">ERRORS</div>
              <div className="text-2xl font-mono font-bold text-red-400">{captureStatus.errors}</div>
            </div>
            <div className="bg-black/50 p-3 rounded border border-cyan-900">
              <div className="text-[10px] text-gray-500 mb-1">UPTIME</div>
              <div className="text-2xl font-mono font-bold text-gray-400">{captureStatus.uptime_seconds.toFixed(1)}s</div>
            </div>
          </div>

          <div className="flex gap-2">
            <button
              onClick={handleStartCapture}
              disabled={captureStatus.running || !selectedInterface || loading}
              className={`flex-1 py-2 text-xs font-mono font-bold border transition-colors ${
                captureStatus.running
                  ? 'bg-green-500/20 text-green-400 border-green-500/50 cursor-not-allowed'
                  : 'bg-transparent text-cyan-400 border-cyan-500/30 hover:bg-cyan-500/10 cursor-pointer'
              }`}
            >
              {captureStatus.running ? 'CAPTURING...' : 'START CAPTURE'}
            </button>
            <button
              onClick={handleStopCapture}
              disabled={!captureStatus.running || loading}
              className={`px-4 py-2 text-xs font-mono font-bold border transition-colors ${
                captureStatus.running
                  ? 'bg-red-500/20 text-red-400 border-red-500/50 hover:bg-red-500/30 cursor-pointer'
                  : 'bg-transparent text-gray-600 border-gray-800 cursor-not-allowed'
              }`}
            >
              STOP
            </button>
          </div>

          {captureStatus.running && (
            <div className="mt-3 p-2 bg-green-500/10 border border-green-500/30 rounded text-[10px] font-mono text-green-400">
              <span className="animate-pulse">●</span> Live capture active on {captureStatus.interface} with filter "{captureStatus.bpf_filter}"
            </div>
          )}
        </div>

        {/* Live Packet Stream */}
        <div className="p-4 bg-black/30 rounded border border-cyan-500/20 flex-1 min-h-0">
          <div className="flex items-center justify-between mb-3">
            <h4 className="text-xs font-bold text-cyan-400 font-mono uppercase tracking-wider">
              LIVE PACKET STREAM
            </h4>
            <span className={`text-[10px] font-mono ${captureStatus.running ? 'text-green-400 animate-pulse' : 'text-gray-500'}`}>
              {captureStatus.running ? '● LIVE' : '● PAUSED'}
            </span>
          </div>
          
          <div className="max-h-96 overflow-y-auto font-mono text-[10px]">
            {allPackets.length === 0 ? (
              <div className="text-gray-500 text-center py-8">
                {captureStatus.running 
                  ? 'Waiting for packets...' 
                  : 'Start capture to see live packets'}
              </div>
            ) : (
              <table className="w-full border-collapse">
                <thead>
                  <tr className="border-b border-cyan-900 text-left">
                    <th className="pb-1 text-gray-500 w-24">TIME</th>
                    <th className="pb-1 text-gray-500 w-28">SRC IP</th>
                    <th className="pb-1 text-gray-500 w-12">SPORT</th>
                    <th className="pb-1 text-gray-500 w-28">DST IP</th>
                    <th className="pb-1 text-gray-500 w-12">DPORT</th>
                    <th className="pb-1 text-gray-500 w-16">PROTO</th>
                    <th className="pb-1 text-gray-500 w-12">SIZE</th>
                    <th className="pb-1 text-gray-500">FLAGS</th>
                  </tr>
                </thead>
                <tbody>
                  {allPackets.slice(0, 50).map((pkt, i) => (
                    <tr key={i} className="border-b border-cyan-900/20 hover:bg-cyan-500/5">
                      <td className="py-1 text-gray-400">
                        {new Date(pkt.timestamp * 1000).toLocaleTimeString()}
                      </td>
                      <td className="py-1 text-gray-300">{pkt.src_ip}</td>
                      <td className="py-1 text-gray-400">{pkt.src_port}</td>
                      <td className="py-1 text-gray-300">{pkt.dst_ip}</td>
                      <td className="py-1 text-gray-400">{pkt.dst_port}</td>
                      <td className="py-1">
                        <span className={protocolColors[pkt.protocol] || 'text-gray-400'}>
                          {pkt.protocol}
                        </span>
                      </td>
                      <td className="py-1 text-gray-400">{pkt.length || pkt.bytes_total || 0} B</td>
                      <td className="py-1 text-gray-500">{pkt.tcp_flags || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}