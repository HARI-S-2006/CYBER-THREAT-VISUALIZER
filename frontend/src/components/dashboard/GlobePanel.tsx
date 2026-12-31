import { Canvas } from '@react-three/fiber'
import { GlobeScene } from '../globe/GlobeScene'
import { useStore } from '../../hooks/useStore'
import { ErrorBoundary } from '../ErrorBoundary'

export function GlobePanel() {
  const { connected, threats } = useStore()

  return (
    <div className="relative h-full w-full">
      <div className="absolute inset-0 z-0">
        <ErrorBoundary
          fallback={
            <div className="h-full w-full flex items-center justify-center bg-cyber-bg text-center p-6">
              <div className="panel p-6 max-w-md">
                <p className="font-mono text-sm font-bold text-cyber-warning mb-2">WEBGL GLOBE UNAVAILABLE</p>
                <p className="text-xs text-cyber-textDim">
                  3D rendering could not initialize on this browser/GPU. Live alerts, metrics, and terminal logs remain active.
                </p>
              </div>
            </div>
          }
        >
          <Canvas
            camera={{ position: [0, 0, 200], fov: 50 }}
            gl={{ antialias: true, alpha: true, preserveDrawingBuffer: false }}
            style={{ width: '100%', height: '100%' }}
          >
            <color attach="background" args={['#000000']} />
            <fog attach="fog" args={['#000000', 100, 500]} />
            
            <ambientLight intensity={0.3} color="#39FF14" />
            <directionalLight position={[200, 200, 200]} intensity={1.5} color="#ffffff" castShadow />
            <pointLight position={[0, 0, 0]} color="#39FF14" intensity={0.5} distance={300} decay={2} />
            
            <GlobeScene />
          </Canvas>
        </ErrorBoundary>
      </div>

      {/* Globe Header Overlay */}
      <div className="absolute top-0 left-0 right-0 z-10 flex items-center justify-between px-4 py-2 pointer-events-none">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded flex items-center justify-center bg-cyber-primary/20 border border-cyber-primary/30">
            <svg className="w-5 h-5 text-cyber-primary" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
            </svg>
          </div>
          <div>
            <h3 className="font-mono text-sm font-bold text-cyber-primary">GLOBAL THREAT MAP</h3>
            <p className="text-xs text-cyber-textDim">LIVE TRAFFIC</p>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className={`status-indicator ${connected ? 'status-online' : 'status-danger'}`}>
            <span className="font-mono text-xs">{connected ? '● LIVE TRAFFIC' : '● OFFLINE'}</span>
          </div>
          
          <div className="hidden lg:flex items-center gap-4 px-3 py-1 bg-cyber-bgSecondary rounded border border-cyber-panelBorder">
            <span className="text-xs text-cyber-textDim">ACTIVE THREATS</span>
            <span className="font-mono text-lg font-bold text-cyber-primary tabular-nums">{threats.length}</span>
          </div>
        </div>
      </div>
    </div>
  )
}