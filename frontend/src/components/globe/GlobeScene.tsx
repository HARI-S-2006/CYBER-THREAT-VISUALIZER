import { useFrame, useThree, useLoader } from '@react-three/fiber'
import { useMemo, useRef, useEffect, useState } from 'react'
import * as THREE from 'three'
import { OrbitControls, Stars, Html } from '@react-three/drei'
import { EffectComposer, Bloom, Vignette } from '@react-three/postprocessing'
import { useStore } from '../../hooks/useStore'

const EARTH_RADIUS = 50
const ARC_HEIGHT = 20
const ATMOSPHERE_RADIUS = EARTH_RADIUS * 1.08

// Texture URLs using reliable CDN sources
const TEXTURES = {
  day: 'https://unpkg.com/three-globe@2.27.1/img/earth-day.jpg',
  night: 'https://unpkg.com/three-globe@2.27.1/img/earth-night.jpg',
  clouds: 'https://unpkg.com/three-globe@2.27.1/img/earth-clouds.png',
  specular: 'https://unpkg.com/three-globe@2.27.1/img/earth-specular.jpg',
  elevation: 'https://unpkg.com/three-globe@2.27.1/img/earth-topology.png',
}

function latLonToVector3(lat: number, lon: number, radius: number = EARTH_RADIUS): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180)
  const theta = (lon + 180) * (Math.PI / 180)
  
  return new THREE.Vector3(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta)
  )
}

// Animated threat arc with pulsing laser effect
function ThreatArc({ 
  startLat, startLon, endLat, endLon, 
  color, intensity, threatType, timestamp
}: {
  startLat: number
  startLon: number
  endLat: number
  endLon: number
  color: THREE.Color
  intensity: number
  threatType: string
  timestamp: number
}) {
  const start = useMemo(() => latLonToVector3(startLat, startLon), [startLat, startLon])
  const end = useMemo(() => latLonToVector3(endLat, endLon), [endLat, endLon])
  const mid = useMemo(() => {
    const m = new THREE.Vector3().addVectors(start, end).multiplyScalar(0.5)
    m.normalize().multiplyScalar(EARTH_RADIUS + ARC_HEIGHT * intensity)
    return m
  }, [start, end, intensity])
  
  const curve = useMemo(() => new THREE.QuadraticBezierCurve3(start, mid, end), [start, mid, end])
  const points = useMemo(() => curve.getPoints(64), [curve])
  
  const geometry = useMemo(() => new THREE.BufferGeometry().setFromPoints(points), [points])
  const material = useMemo(() => new THREE.LineBasicMaterial({
    color,
    transparent: true,
    opacity: 0.9,
    blending: THREE.AdditiveBlending,
    linewidth: 2,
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
    const p = Math.min(1, (clock.getElapsedTime() * 0.8) % 1)
    const drawPoints = Math.max(2, Math.floor(p * 65))
    geometry.setDrawRange(0, drawPoints)
    
    // Pulse the arc intensity
    const pulse = Math.sin(clock.getElapsedTime() * 8) * 0.15 + 0.85
    material.opacity = pulse * 0.9
  })

  return <primitive object={line} />
}

// Realistic Earth with textures, atmosphere, and clouds
function RealisticEarth({ isUnderAttack }: { isUnderAttack: boolean }) {
  const earthRef = useRef<THREE.Mesh>(null)
  const atmosphereRef = useRef<THREE.Mesh>(null)
  const cloudsRef = useRef<THREE.Mesh>(null)
  
  const dayTexture = useLoader(THREE.TextureLoader, TEXTURES.day)
  const nightTexture = useLoader(THREE.TextureLoader, TEXTURES.night)
  const cloudsTexture = useLoader(THREE.TextureLoader, TEXTURES.clouds)
  const specularTexture = useLoader(THREE.TextureLoader, TEXTURES.specular)
  const elevationTexture = useLoader(THREE.TextureLoader, TEXTURES.elevation)

  // Configure texture settings
  useEffect(() => {
    [dayTexture, nightTexture, cloudsTexture, specularTexture, elevationTexture].forEach(tex => {
      tex.wrapS = THREE.RepeatWrapping
      tex.wrapT = THREE.RepeatWrapping
      tex.anisotropy = 16
    })
  }, [dayTexture, nightTexture, cloudsTexture, specularTexture, elevationTexture])

  // Earth material with realistic shading
  const earthMaterial = useMemo(() => {
    const mat = new THREE.MeshStandardMaterial({
      map: dayTexture,
      roughness: 0.7,
      metalness: 0.1,
      bumpMap: elevationTexture,
      bumpScale: 0.15,
      specularMap: specularTexture,
      specularIntensity: 0.3,
    })
    mat.onBeforeCompile = (shader) => {
      shader.uniforms.nightTexture = { value: nightTexture }
      shader.fragmentShader = shader.fragmentShader.replace(
        '#include <dithering_fragment>',
        `
        vec4 nightColor = texture2D(nightTexture, vUv);
        float dayNightMix = smoothstep(0.0, 0.3, dot(normalize(vNormal), normalize(vec3(1.0, 0.3, 0.5))));
        gl_FragColor.rgb = mix(nightColor.rgb, gl_FragColor.rgb, dayNightMix);
        #include <dithering_fragment>
        `
      )
    }
    return mat
  }, [dayTexture, nightTexture, elevationTexture, specularTexture])

  // Clouds material
  const cloudsMaterial = useMemo(() => new THREE.MeshStandardMaterial({
    map: cloudsTexture,
    transparent: true,
    opacity: 0.4,
    depthWrite: false,
    side: THREE.DoubleSide,
  }), [cloudsTexture])

  // Atmosphere material with glow
  const atmosphereMaterial = useMemo(() => new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uGlowColor: { value: new THREE.Color(0x0088FF) },
      uIntensity: { value: isUnderAttack ? 1.5 : 1.0 },
    },
    vertexShader: `
      varying vec3 vNormal;
      varying vec3 vPosition;
      void main() {
        vNormal = normalize(normalMatrix * normal);
        vPosition = (modelMatrix * vec4(position, 1.0)).xyz;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `,
    fragmentShader: `
      uniform float uTime;
      uniform vec3 uGlowColor;
      uniform float uIntensity;
      varying vec3 vNormal;
      varying vec3 vPosition;
      void main() {
        float intensity = pow(0.6 - dot(vNormal, vec3(0.0, 0.0, 1.0)), 3.0);
        float pulse = 1.0 + sin(uTime * 2.0) * 0.1;
        vec3 color = uGlowColor * intensity * uIntensity * pulse;
        float alpha = intensity * 0.6 * uIntensity;
        gl_FragColor = vec4(color, alpha);
      }
    `,
    transparent: true,
    side: THREE.BackSide,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  }), [isUnderAttack])

  // Animate rotation and atmosphere pulse
  useFrame(({ clock }) => {
    const time = clock.getElapsedTime()
    
    if (earthRef.current) {
      earthRef.current.rotation.y = time * 0.02
      cloudsRef.current && (cloudsRef.current.rotation.y = time * 0.022)
    }
    
    if (atmosphereRef.current) {
      atmosphereRef.current.material.uniforms.uTime.value = time
      atmosphereRef.current.rotation.y = time * 0.01
    }
  })

  return (
    <group>
      {/* Main Earth with realistic textures */}
      <mesh ref={earthRef} castShadow receiveShadow>
        <sphereGeometry args={[EARTH_RADIUS, 128, 128]} />
        {earthMaterial}
      </mesh>

      {/* Cloud layer */}
      <mesh ref={cloudsRef}>
        <sphereGeometry args={[EARTH_RADIUS * 1.015, 64, 64]} />
        {cloudsMaterial}
      </mesh>

      {/* Atmosphere glow */}
      <mesh ref={atmosphereRef}>
        <sphereGeometry args={[ATMOSPHERE_RADIUS, 64, 64]} />
        {atmosphereMaterial}
      </mesh>
    </group>
  )
}

// Animated data particles around the globe
function DataParticles() {
  const particlesRef = useRef<THREE.Points>(null)
  const count = 800
  
  useEffect(() => {
    const positions = new Float32Array(count * 3)
    const colors = new Float32Array(count * 3)
    const sizes = new Float32Array(count)
    const velocities = new Float32Array(count * 3)
    
    for (let i = 0; i < count; i++) {
      const radius = EARTH_RADIUS + 5 + Math.random() * 30
      const phi = Math.acos(2 * Math.random() - 1)
      const theta = 2 * Math.PI * Math.random()
      
      positions[i * 3] = radius * Math.sin(phi) * Math.cos(theta)
      positions[i * 3 + 1] = radius * Math.cos(phi)
      positions[i * 3 + 2] = radius * Math.sin(phi) * Math.sin(theta)
      
      // Color based on height
      const height = radius - EARTH_RADIUS
      colors[i * 3] = 0.0
      colors[i * 3 + 1] = 0.5 + height / 30 * 0.5
      colors[i * 3 + 2] = 1.0
      
      sizes[i] = 0.3 + Math.random() * 0.5
      
      // Orbital velocity
      const speed = 0.0005 + Math.random() * 0.001
      velocities[i * 3] = speed * Math.cos(theta)
      velocities[i * 3 + 1] = 0
      velocities[i * 3 + 2] = speed * Math.sin(theta)
    }
    
    const geometry = new THREE.BufferGeometry()
    geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3))
    geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3))
    geometry.setAttribute('size', new THREE.BufferAttribute(sizes, 1))
    geometry.setAttribute('velocity', new THREE.BufferAttribute(velocities, 3))
    
    const material = new THREE.PointsMaterial({
      size: 1,
      vertexColors: true,
      transparent: true,
      opacity: 0.8,
      blending: THREE.AdditiveBlending,
      sizeAttenuation: true,
    })
    
    if (particlesRef.current) {
      particlesRef.current.geometry = geometry
      particlesRef.current.material = material
    }
  }, [])
  
  useFrame(({ clock }) => {
    if (particlesRef.current) {
      const positions = particlesRef.current.geometry.attributes.position.array
      const velocities = particlesRef.current.geometry.attributes.velocity.array
      const count = positions.length / 3
      
      for (let i = 0; i < count; i++) {
        positions[i * 3] += velocities[i * 3]
        positions[i * 3 + 2] += velocities[i * 3 + 2]
        
        // Wrap around
        const radius = Math.sqrt(
          positions[i * 3] ** 2 + 
          positions[i * 3 + 1] ** 2 + 
          positions[i * 3 + 2] ** 2
        )
        if (radius > EARTH_RADIUS + 40 || radius < EARTH_RADIUS + 5) {
          const phi = Math.acos(2 * Math.random() - 1)
          const theta = 2 * Math.PI * Math.random()
          const newRadius = EARTH_RADIUS + 5 + Math.random() * 30
          positions[i * 3] = newRadius * Math.sin(phi) * Math.cos(theta)
          positions[i * 3 + 1] = newRadius * Math.cos(phi)
          positions[i * 3 + 2] = newRadius * Math.sin(phi) * Math.sin(theta)
        }
      }
      particlesRef.current.geometry.attributes.position.needsUpdate = true
      particlesRef.current.rotation.y = clock.getElapsedTime() * 0.005
    }
  })
  
  return <points ref={particlesRef as any} />
}

// Country labels for major attack sources/targets
function CountryLabels({ threats }: { threats: any[] }) {
  const labelRefs = useRef<Map<string, THREE.Object3D>>(new Map())
  
  useEffect(() => {
    // Cleanup old labels
    labelRefs.current.forEach((obj) => {
      obj.removeFromParent()
    })
    labelRefs.current.clear()
  }, [threats])
  
  return null // We'll use HTML overlay instead for better performance
}

interface ThreatData {
  src_ip: string
  dst_ip: string
  src_lat: number
  src_lon: number
  dst_lat: number
  dst_lon: number
  threat_type: string
  threat_score: number
  threat_level: string
  timestamp: number
  src_country?: string
  dst_country?: string
}

function AttackMarker({ threat }: { threat: ThreatData; isSource: boolean }) {
  const markerRef = useRef<THREE.Mesh>(null)
  const [hovered, setHovered] = useState(false)
  const lat = threat.isSource ? threat.src_lat : threat.dst_lat
  const lon = threat.isSource ? threat.src_lon : threat.dst_lon
  const ip = threat.isSource ? threat.src_ip : threat.dst_ip
  const country = threat.isSource ? threat.src_country : threat.dst_country
  const score = threat.threat_score
  
  const position = useMemo(() => latLonToVector3(lat, lon, EARTH_RADIUS + 1.5), [lat, lon])
  const color = useMemo(() => {
    if (score > 0.8) return new THREE.Color(0xFF0033)
    if (score > 0.6) return new THREE.Color(0xFF6600)
    if (score > 0.4) return new THREE.Color(0xFFCC00)
    return new THREE.Color(0x00FF88)
  }, [score])
  
  useFrame(({ clock }) => {
    if (markerRef.current) {
      markerRef.current.position.copy(position)
      markerRef.current.lookAt(0, 0, 0)
      markerRef.current.scale.setScalar(1 + Math.sin(clock.getElapsedTime() * 3) * 0.15)
      if (hovered) {
        markerRef.current.material.color.lerp(new THREE.Color(0xFFFFFF), 0.1)
      } else {
        markerRef.current.material.color.lerp(color, 0.1)
      }
    }
  })
  
  return (
    <mesh
      ref={markerRef}
      position={position}
      onPointerOver={() => setHovered(true)}
      onPointerOut={() => setHovered(false)}
    >
      <sphereGeometry args={[0.8, 16, 16]} />
      <meshBasicMaterial
        color={color}
        transparent
        opacity={0.9}
        blending={THREE.AdditiveBlending}
      />
    </mesh>
  )
}

// Main Globe Scene
export function GlobeScene() {
  const { anomalies, threats, showArcs, showThreatsOnly, autoRotate } = useStore()
  
  // Combine anomalies and threats for visualization
  const packets = anomalies.filter((a: any) => !a.is_anomaly && a.features)
  const threatList = [...anomalies.filter((a: any) => a.is_anomaly), ...threats]
  
  // Generate threat arcs from real data
  const threatArcs = useMemo(() => {
    if (!showArcs) return []
    
    const source = showThreatsOnly ? threatList : [...threatList, ...packets]
    
    return source
      .filter((t: any) => t.src_lat != null && t.dst_lat != null && t.src_lon != null && t.dst_lon != null && (showThreatsOnly ? (t.threat_score ?? 0) > 0.3 : true))
      .slice(0, 80)
      .map((item: any, index: number) => {
        const score = item.threat_score ?? item.anomaly_score ?? 0
        const isThreat = item.is_anomaly === true || item.anomaly === true
        return {
          ...item,
          color: new THREE.Color(
            score > 0.8 ? 0xFF0033 :
            score > 0.6 ? 0xFF6600 :
            score > 0.4 ? 0xFFCC00 :
            0x39FF14
          ),
          progress: 0,
          intensity: 1 + score,
          isThreat,
          index,
        }
      })
  }, [threats, anomalies, showArcs, showThreatsOnly])
  
  // Determine if under active attack
  const isUnderAttack = useMemo(() => {
    if (threats.length === 0 && anomalies.length === 0) return false
    const latestThreat = threats[0]
    const latestAnomaly = anomalies.find((a: any) => a.is_anomaly)
    const latestTimestamp = latestThreat?.timestamp || latestAnomaly?.timestamp || 0
    return (Date.now() / 1000 - latestTimestamp) < 30
  }, [threats, anomalies])

  // Recent threats for markers
  const recentThreats = useMemo(() => {
    return [...threats, ...anomalies.filter((a: any) => a.is_anomaly)]
      .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0))
      .slice(0, 20)
  }, [threats, anomalies])

  return (
    <>
      <OrbitControls 
        enablePan={false} 
        enableZoom={true} 
        minDistance={65} 
        maxDistance={400}
        autoRotate={autoRotate}
        autoRotateSpeed={0.3}
        enableDamping
        dampingFactor={0.05}
      />
      
      <Stars radius={500} depth={100} count={8000} factor={4} saturation={0} fade speed={0.5} />
      
      {/* Realistic Earth with textures, atmosphere, clouds */}
      <RealisticEarth isUnderAttack={isUnderAttack} />
      
      {/* Data particles orbiting the globe */}
      <DataParticles />
      
      {/* Threat arcs */}
      {threatArcs.map((arc, i) => (
        <ThreatArc
          key={`${arc.src_ip}-${arc.dst_ip}-${arc.index}`}
          startLat={arc.src_lat}
          startLon={arc.src_lon}
          endLat={arc.dst_lat}
          endLon={arc.dst_lon}
          color={arc.color}
          intensity={arc.intensity}
          threatType={arc.threat_type}
          timestamp={arc.timestamp}
        />
      ))}
      
      {/* Source and destination markers */}
      {recentThreats.flatMap((threat: any, index: number) => [
        threat.src_lat != null && threat.src_lon != null && (
          <AttackMarker 
            key={`src-${threat.src_ip}-${index}`}
            threat={{ ...threat, isSource: true }}
            isSource={true}
          />
        ),
        threat.dst_lat != null && threat.dst_lon != null && (
          <AttackMarker 
            key={`dst-${threat.dst_ip}-${index}`}
            threat={{ ...threat, isSource: false }}
            isSource={false}
          />
        ),
      ])}

      <EffectComposer>
        <Bloom 
          luminanceThreshold={0.15} 
          luminanceSmoothing={0.9} 
          intensity={1.8} 
          mipmapBlur 
        />
        <Vignette 
          offset={0.3} 
          darkness={0.4} 
        />
      </EffectComposer>
    </>
  )
}