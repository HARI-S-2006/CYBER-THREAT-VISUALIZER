import { useStore } from '../../hooks/useStore'

export function ThreatPanel() {
  const { threats } = useStore()

  const threatTypes = threats.reduce<Record<string, number>>((acc, t: any) => {
    const type = t.threat_type || 'UNKNOWN'
    acc[type] = (acc[type] || 0) + 1
    return acc
  }, {})

  const sortedTypes = Object.entries(threatTypes)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)

  const threatLevels = threats.reduce<Record<string, number>>((acc, t: any) => {
    const level = t.threat_level || 'INFO'
    acc[level] = (acc[level] || 0) + 1
    return acc
  }, {})

  const levelEntries = Object.entries(threatLevels)

  return (
    <div className="h-full flex flex-col panel border-l border-cyber-panelBorder bg-cyber-bgSecondary">
      <div className="panel-header">
        <h2 className="panel-title">THREAT INTELLIGENCE</h2>
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-4">
        {/* Active Threats Summary */}
        <div className="panel p-4">
          <h3 className="panel-title mb-3">ACTIVE THREATS</h3>
          <div className="space-y-2 text-xs">
            {levelEntries.map(([level, count]) => (
              <div key={level} className="flex items-center justify-between">
                <span className={`font-mono text-xs ${{
                  CRITICAL: 'text-red-400',
                  HIGH: 'text-red-400',
                  MEDIUM: 'text-yellow-400',
                  LOW: 'text-yellow-400',
                  INFO: 'text-cyan-400',
                }[level] || 'text-cyan-400'}`}>
                  {level}
                </span>
                <span className="font-mono text-xs text-cyber-primary">{count}</span>
              </div>
            ))}
            {levelEntries.length === 0 && (
              <div className="text-center text-cyber-textDim py-4 text-xs">
                NO ACTIVE THREATS
              </div>
            )}
          </div>
        </div>

        {/* Live Alerts */}
        <div className="border-t border-cyber-panelBorder pt-4">
          <h3 className="panel-title mb-3">LIVE ALERTS</h3>
          <div className="space-y-2 text-xs max-h-64 overflow-y-auto">
            {threats.length === 0 ? (
              <div className="text-center text-cyber-textDim py-4 text-xs">
                NO ACTIVE ALERTS
              </div>
            ) : (
              threats.slice(0, 10).map((alert, idx) => (
                <div 
                  key={alert.id ?? `${alert.src_ip}-${alert.timestamp}-${idx}`} 
                  className={`group panel p-3 transition-colors ${
                    alert.threat_score > 0.7 ? 'border-l-4 border-l-red-500 bg-red-500/5' :
                    alert.threat_score > 0.5 ? 'border-l-4 border-l-orange-500 bg-orange-500/5' :
                    'border-l-4 border-l-yellow-500 bg-yellow-500/5'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 mb-1">
                        <span className={`badge ${alert.threat_score > 0.7 ? 'badge-danger' : alert.threat_score > 0.5 ? 'badge-warning' : 'badge-warning'}`}>
                          {alert.threat_type}
                        </span>
                        <span className="font-mono text-xs text-cyber-textDim">
                          {(alert.threat_score * 100).toFixed(0)}%
                        </span>
                      </div>
                      <p className="font-mono text-xs text-cyber-text truncate">
                        {alert.src_ip}:{alert.src_port ?? alert.features?.src_port ?? '*'} → {alert.dst_ip}:{alert.dst_port ?? alert.features?.dst_port ?? '*'}
                      </p>
                      <p className="text-xs text-cyber-textDim">
                        {alert.src_country ?? 'Unknown'} → {alert.dst_country ?? 'Local'}
                      </p>
                    </div>
                    <div className="text-right flex-shrink-0 ml-2">
                      <p className={`font-mono text-lg font-bold ${
                        alert.threat_score > 0.7 ? 'text-red-400' :
                        alert.threat_score > 0.5 ? 'text-orange-400' : 'text-yellow-400'
                      }`}>
                        {(alert.threat_score * 100).toFixed(0)}%
                      </p>
                      <p className="text-[9px] text-cyber-textDim">
                        {new Date(alert.timestamp * 1000).toLocaleTimeString()}
                      </p>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Threat Types Breakdown */}
        <div className="border-t border-cyber-panelBorder pt-4">
          <h3 className="panel-title mb-3">THREAT TYPES</h3>
          <div className="space-y-2">
            {sortedTypes.length === 0 ? (
              <div className="text-center text-cyber-textDim py-4 text-xs">
                NO THREATS CLASSIFIED
              </div>
            ) : (
              sortedTypes.map(([type, count]) => (
                <div key={type} className="group">
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-mono text-xs text-cyber-textDim">{type}</span>
                    <span className="font-mono text-xs text-cyber-primary">{count}</span>
                  </div>
                  <div className="h-2 bg-cyber-bgSecondary rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-cyber-primary to-cyber-danger rounded-full transition-all duration-500"
                      style={{ width: `${(count / sortedTypes[0][1]) * 100}%` }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}