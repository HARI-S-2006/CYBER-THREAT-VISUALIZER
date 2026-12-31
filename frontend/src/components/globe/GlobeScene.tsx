import { useFrame, useThree } from '@react-three/fiber'
import { useMemo, useRef, useEffect } from 'react'
import * as THREE from 'three'
import { OrbitControls, Stars } from '@react-three/drei'
import { EffectComposer, Bloom } from '@react-three/postprocessing'
import { useStore } from '../../hooks/useStore'

const EARTH_RADIUS = 50
const ARC_HEIGHT = 20

function latLonToVector3(lat: number, lon: number, radius: number = EARTH_RADIUS): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180)
  const theta = (lon + 180) * (Math.PI / 180)
  
  return new THREE.Vector3(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta)
  )
}

function ThreatArc({ 
  startLat, startLon, endLat, endLon, 
  color, intensity 
}: {
  startLat: number
  startLon: number
  endLat: number
  endLon: number
  color: THREE.Color
  progress: number
  intensity: number
}) {
  const start = useMemo(() => latLonToVector3(startLat, startLon), [startLat, startLon])
  const end = useMemo(() => latLonToVector3(endLat, endLon), [endLat, endLon])
  const mid = useMemo(() => {
    const m = new THREE.Vector3().addVectors(start, end).multiplyScalar(0.5)
    m.normalize().multiplyScalar(EARTH_RADIUS + ARC_HEIGHT * intensity)
    return m
  }, [start, end, intensity])
  
  const curve = useMemo(() => new THREE.QuadraticBezierCurve3(start, mid, end), [start, mid, end])
  const points = useMemo(() => curve.getPoints(32), [curve])
  
  const geometry = useMemo(() => new THREE.BufferGeometry().setFromPoints(points), [points])
  const material = useMemo(() => new THREE.LineBasicMaterial({
    color,
    transparent: true,
    opacity: 0.85,
  }), [color])
  const line = useMemo(() => new THREE.Line(geometry, material), [geometry, material])

  useEffect(() => {
    return () => {
      geometry.dispose()
      material.dispose()
    }
  }, [geometry, material])
  
  // Animate a laser pulse traveling along the arc
  useFrame(({ clock }) => {
    const p = Math.min(1, (clock.getElapsedTime() * 0.6) % 1)
    const drawPoints = Math.max(2, Math.floor(p * 33))
    geometry.setDrawRange(0, drawPoints)
  })
  
  return <primitive object={line} />
}

function CyberEarth({ isUnderAttack }: { isUnderAttack: boolean }) {
  const earthRef = useRef<THREE.Mesh>(null)
  const wireframeRef = useRef<THREE.Mesh>(null)
  
  const targetColor = useMemo(() => new THREE.Color(isUnderAttack ? 0xFF0033 : 0x00FF41), [isUnderAttack])
  const coreTargetColor = useMemo(() => new THREE.Color(isUnderAttack ? 0x220005 : 0x020813), [isUnderAttack])
  
  useFrame(({ clock }) => {
    if (earthRef.current) {
      earthRef.current.rotation.y = clock.getElapsedTime() * 0.05
      const material = earthRef.current.material as THREE.MeshBasicMaterial
      material.color.lerp(coreTargetColor, 0.05)
    }
    if (wireframeRef.current) {
      wireframeRef.current.rotation.y = clock.getElapsedTime() * 0.05
      const material = wireframeRef.current.material as THREE.MeshBasicMaterial
      material.color.lerp(targetColor, 0.05)
    }
  })
  
  return (
    <group>
      {/* Solid inner core */}
      <mesh ref={earthRef as any}>
        <icosahedronGeometry args={[EARTH_RADIUS * 0.98, 4]} />
        <meshBasicMaterial
          color={0x020813}
          transparent
          opacity={0.9}
        />
      </mesh>
      
      {/* Glowing wireframe outer layer */}
      <mesh ref={wireframeRef as any}>
        <icosahedronGeometry args={[EARTH_RADIUS, 4]} />
        <meshBasicMaterial
          color={0x00FF41}
          wireframe
          transparent
          opacity={0.3}
        />
      </mesh>
    </group>
  )
}

function DataNodes() {
  const nodesRef = useRef<THREE.Points>(null)
  const count = 1000
  
  useEffect(() => {
    const positions = new Float32Array(count * 3)
    for (let i = 0; i < count; i++) {
      const radius = EARTH_RADIUS + Math.random() * 20
      const phi = Math.acos(2 * Math.random() - 1)
      const theta = 2 * Math.PI * Math.random()
      
      positions[i * 3] = radius * Math.sin(phi) * Math.cos(theta)
      positions[i * 3 + 1] = radius * Math.cos(phi)
      positions[i * 3 + 2] = radius * Math.sin(phi) * Math.sin(theta)
    }
    
    const geometry = new THREE.BufferGeometry()
    geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3))
    
    const material = new THREE.PointsMaterial({
      color: 0x00FFFF,
      size: 0.5,
      transparent: true,
      opacity: 0.8,
      blending: THREE.AdditiveBlending,
    })
    
    if (nodesRef.current) {
      nodesRef.current.geometry = geometry
      nodesRef.current.material = material
    }
  }, [])
  
  useFrame(({ clock }) => {
    if (nodesRef.current) {
      nodesRef.current.rotation.y = clock.getElapsedTime() * 0.03
      nodesRef.current.rotation.z = Math.sin(clock.getElapsedTime() * 0.01) * 0.1
    }
  })
  
  return <points ref={nodesRef as any} />
}

export function GlobeScene() {
  const { anomalies, threats, showArcs, showThreatsOnly, autoRotate } = useStore()
  
  // Use anomalies as primary source for packets (normal traffic) and threats for anomalies
  const packets = anomalies.filter((a: any) => !a.is_anomaly && a.features)
  const threatList = [...anomalies.filter((a: any) => a.is_anomaly), ...threats]
  
  const threatArcs = useMemo(() => {
    if (!showArcs) return []

    const source = showThreatsOnly ? threatList : [...threatList, ...packets]
    
    return source
      .filter((t: any) => t.src_lat != null && t.dst_lat != null && (showThreatsOnly ? (t.threat_score ?? 0) > 0.3 : true))
      .slice(0, 50)
      .map((item: any) => {
        const score = item.threat_score ?? item.anomaly_score ?? 0
        return {
          ...item,
          color: new THREE.Color(
            score > 0.7 ? 0xFF0033 :
            score > 0.5 ? 0xFF8800 :
            score > 0.3 ? 0xFFCC00 :
            0x39FF14
          ),
          progress: 0,
          intensity: 1 + score,
        }
      })
  }, [threats, anomalies, showArcs, showThreatsOnly])
  
  const isUnderAttack = useMemo(() => {
    if (threats.length === 0 && anomalies.length === 0) return false;
    const latestThreat = threats[0];
    const latestAnomaly = anomalies.find((a: any) => a.is_anomaly);
    const latestTimestamp = latestThreat?.timestamp || latestAnomaly?.timestamp || 0;
    return (Date.now() / 1000 - latestTimestamp) < 15;
  }, [threats, anomalies])

  return (
    <>
      <OrbitControls 
        enablePan={false} 
        enableZoom={true} 
        minDistance={60} 
        maxDistance={300}
        autoRotate={autoRotate}
        autoRotateSpeed={0.5}
      />
      
      <Stars radius={100} depth={50} count={5000} factor={4} saturation={0} fade speed={1} />
      
      <CyberEarth isUnderAttack={isUnderAttack} />
      <DataNodes />
      
      {threatArcs.map((arc, i) => (
        <ThreatArc
          key={`${arc.src_ip}-${arc.dst_ip}-${i}`}
          startLat={arc.src_lat}
          startLon={arc.src_lon}
          endLat={arc.dst_lat}
          endLon={arc.dst_lon}
          color={arc.color}
          progress={0.5}
          intensity={arc.intensity}
        />
      ))}

      <EffectComposer>
        <Bloom 
          luminanceThreshold={0.2} 
          luminanceSmoothing={0.9} 
          intensity={1.5} 
          mipmapBlur 
        />
      </EffectComposer>
    </>
  )
}