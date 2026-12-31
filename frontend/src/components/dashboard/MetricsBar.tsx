import { useStore } from '../../hooks/useStore'

const metrics = [
  { 
    label: 'PACKETS / SEC', 
    key: 'packets_per_sec', 
    format: (v: number) => v.toFixed(1),
    colorClass: 'text-cyber-primary',
    unit: '',
  },
  { 
    label: 'TOTAL PKTS', 
    key: 'total_packets', 
    format: (v: number) => v.toLocaleString(),
    colorClass: 'text-cyber-secondary',
    unit: '',
  },
  { 
    label: 'ACTIVE FLOWS', 
    key: 'active_flows', 
    format: (v: number) => v.toLocaleString(),
    colorClass: 'text-cyber-info',
    unit: '',
  },
  { 
    label: 'THREATS', 
    key: 'threats_detected', 
    format: (v: number) => v.toLocaleString(),
    colorClass: 'text-cyber-danger',
    unit: '',
  },
  { 
    label: 'ANOMALY RATE', 
    key: 'anomaly_rate', 
    format: (v: number) => `${(v * 100).toFixed(2)}%`,
    colorClass: 'text-cyber-warning',
    unit: '',
  },
  { 
    label: 'UPTIME', 
    key: 'uptime_seconds', 
    format: (v: number) => {
      const h = Math.floor(v / 3600)
      const m = Math.floor((v % 3600) / 60)
      const s = Math.floor(v % 60)
      return `${h.toString().padStart(2, '0')}:${m.toString().padStart(2, '0')}:${s.toString().padStart(2, '0')}`
    },
    colorClass: 'text-cyber-primary',
    unit: '',
  },
]

export function MetricsBar() {
  const { stats } = useStore()

  return (
    <section className="metrics-bar panel border-t border-cyber-panelBorder">
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {metrics.map((metric, index) => (
          <div 
            key={metric.key}
            className="metric-card p-4 relative overflow-hidden"
          >
            <span className="text-xs text-cyber-textDim uppercase tracking-wider mb-1 block">
              {metric.label}
            </span>
            <div className="flex items-baseline gap-1">
              <span className={`font-mono text-2xl font-bold ${metric.colorClass} tabular-nums`}>
                {stats?.[metric.key] !== undefined 
                  ? metric.format(stats[metric.key]) 
                  : '0'}
              </span>
              <span className="text-xs text-cyber-textDim mt-1">
                {metric.unit}
              </span>
            </div>
          </div>
        ))}
      </div>
    </section>
  )
}