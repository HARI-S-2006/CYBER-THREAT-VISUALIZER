import { useStore } from '../../hooks/useStore'
import { cn } from '../../utils/cn'

export function TerminalLog() {
  const { anomalies, threats } = useStore()
  
  // Combine anomalies and threats for terminal log
  const allEvents = [...anomalies, ...threats].sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0))
  
  const logEntries = allEvents.slice(0, 20).map((p, i) => {
    const features = p.features || p
    return {
      id: i,
      timestamp: p.timestamp ?? Date.now() / 1000,
      src: `${features.src_ip || '?'}:${features.src_port || '?'}`,
      dst: `${features.dst_ip || '?'}:${features.dst_port || '?'}`,
      protocol: features.protocol || '?',
      size: features.length || features.pkt_len || features.byte_count || 0,
      anomaly: p.is_anomaly || p.anomaly || false,
      threat_type: p.threat_type || p.threat_details?.threat_type || 'ANOMALY',
    }
  })
  
  const formatTime = (ts: number) => (Number.isFinite(ts) ? new Date(ts * 1000).toLocaleTimeString() : '--:--:--')
  
  return (
    <div className="flex-1 overflow-hidden flex flex-col">
      <div className="flex-1 overflow-y-auto pr-2 custom-scrollbar">
        <div className="space-y-1 p-2">
          {logEntries.length === 0 ? (
            <div className="text-cyber-textDim text-center py-8 text-xs">
              WAITING FOR TRAFFIC...
            </div>
          ) : (
            logEntries.map((entry) => (
              <div
                key={entry.id}
                className={cn(
                  'log-entry font-mono text-xs',
                  entry.anomaly && 'threat',
                  entry.threat_type && entry.threat_type !== 'UNKNOWN' && 'threat'
                )}
              >
                <span className="text-cyber-primary">[{formatTime(entry.timestamp)}]</span>
                <span className="text-cyber-textDim mx-1">|</span>
                <span className="text-cyber-primary">{entry.src}</span>
                <span className="text-cyber-textDim">→</span>
                <span className="text-cyber-secondary">{entry.dst}</span>
                <span className="text-cyber-textDim mx-1">|</span>
                <span className={cn(
                  'badge badge-xs',
                  entry.protocol === 'TCP' && 'badge-primary',
                  entry.protocol === 'UDP' && 'badge-warning',
                  entry.protocol === 'ICMP' && 'badge-info'
                )}>
                  {entry.protocol}
                </span>
                <span className="text-cyber-textDim mx-1">|</span>
                <span className="text-cyber-textDim">{entry.size}B</span>
                {entry.anomaly && (
                  <>
                    <span className="text-cyber-textDim mx-1">|</span>
                    <span className="badge badge-danger">{entry.threat_type}</span>
                  </>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  )
}

function formatTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString()
}