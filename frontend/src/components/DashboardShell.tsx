import { useEffect, useState } from 'react'
import { TopBar } from './ui/TopBar'
import { GlobePanel } from './dashboard/GlobePanel'
import { AttackConsole } from './dashboard/AttackConsole'
import { ThreatPanel } from './dashboard/ThreatPanel'
import { MetricsBar } from './dashboard/MetricsBar'
import { LiveNetworkView } from './dashboard/LiveNetworkView'
import { SimulationLabView } from './dashboard/SimulationLabView'
import { ThreatMatrix } from './hud/ThreatMatrix'
import { TerminalLog } from './hud/TerminalLog'
import { SystemStatus } from './hud/SystemStatus'
import { useWebSocket } from '@/hooks/useWebSocket'
import { ThreatAlert } from './hud/ThreatAlert'

type ViewTab = 'command' | 'live' | 'lab'

export function DashboardShell() {
  const { connect, disconnect } = useWebSocket()
  const [view, setView] = useState<ViewTab>('command')

  useEffect(() => {
    connect()
    return () => disconnect()
  }, [connect, disconnect])

  return (
    <div className="dashboard-shell h-screen w-screen bg-cyber-bg overflow-hidden flex flex-col">
      {/* CRT Scanlines */}
      <div className="fixed inset-0 pointer-events-none z-50" style={{
        background: 'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(57, 255, 20, 0.03) 2px, rgba(57, 255, 20, 0.03) 4px)',
        animation: 'scanline 8s linear infinite',
        opacity: 0.5,
      }} />

      {/* Top Bar */}
      <TopBar />

      {/* Main Navigation Bar */}
      <nav className="shrink-0 mt-14 px-4 py-1.5 bg-cyber-bgSecondary border-b border-cyber-panelBorder flex items-center gap-2 z-20">
        {[
          { id: 'command', label: 'COMMAND CENTER' },
          { id: 'live', label: 'LIVE NETWORK' },
          { id: 'lab', label: 'ATTACK SIMULATION LAB' },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setView(tab.id as ViewTab)}
            className={`px-3 py-1 text-xs font-mono font-bold rounded border transition-colors ${
              view === tab.id
                ? 'bg-cyber-primary/20 text-cyber-primary border-cyber-primary/60'
                : 'text-cyber-textDim border-transparent hover:text-cyber-text hover:border-cyber-panelBorder'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
        {view === 'command' && (
          <>
            <div className="flex-1 grid grid-cols-12 min-h-0 overflow-hidden">
              {/* Left Panel - Attack Console */}
              <aside className="col-span-3 xl:col-span-2 panel border-r border-cyber-panelBorder rounded-none p-4 flex flex-col min-h-0 overflow-hidden">
                <AttackConsole />
              </aside>

              {/* Center - 3D Globe */}
              <section className="col-span-6 xl:col-span-7 relative min-h-0 overflow-hidden">
                <GlobePanel />

                {/* Bottom Status Bar */}
                <div className="absolute bottom-0 left-0 right-0 z-10 panel border-t border-cyber-panelBorder rounded-none px-4 py-2">
                  <SystemStatus />
                </div>
              </section>

              {/* Right Panel - Threat Intelligence */}
              <aside className="col-span-3 panel border-l border-cyber-panelBorder rounded-none flex flex-col min-h-0 overflow-hidden">
                <ThreatPanel />
              </aside>
            </div>

            {/* Bottom Sections */}
            <section className="shrink-0 flex flex-col border-t border-cyber-panelBorder max-h-64 overflow-y-auto">
              <MetricsBar />
              <div className="grid grid-cols-1 lg:grid-cols-2 min-h-0">
                <section className="panel rounded-none border-t border-r border-cyber-panelBorder">
                  <ThreatMatrix />
                </section>
                <section className="panel rounded-none border-t border-cyber-panelBorder flex flex-col max-h-48 overflow-hidden">
                  <TerminalLog />
                </section>
              </div>
            </section>
          </>
        )}

        {view === 'live' && <LiveNetworkView />}
        {view === 'lab' && <SimulationLabView />}
      </div>

      {/* Global Threat Alert */}
      <ThreatAlert />
    </div>
  )
}