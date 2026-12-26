import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { prefersReducedMotion } from '../../lib/gsapEngine';
import styles from './ThreeBoundaryStage.module.css';

export type BoundaryTone = 'block' | 'allow' | 'approve';

interface ThreeBoundaryStageProps {
  tone: BoundaryTone;
  agentLabel: string;
  upstreamLabel: string;
}

function hexForTone(tone: BoundaryTone): number {
  switch (tone) {
    case 'block':
      return 0xff3b52;
    case 'allow':
      return 0x30d158;
    case 'approve':
      return 0x409cff;
  }
}

function canUseWebGL(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') return false;
  if (prefersReducedMotion()) return false;
  try {
    const probe = document.createElement('canvas');
    return Boolean(probe.getContext('webgl2') || probe.getContext('webgl'));
  } catch {
    return false;
  }
}

/**
 * Custom GLSL volumetric seam filament sitting strictly inside the glass boundary slab.
 */
const SEAM_VERT = /* glsl */ `
varying vec2 vUv;
void main() {
  vUv = uv;
  gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
}
`;

const SEAM_FRAG = /* glsl */ `
precision highp float;
varying vec2 vUv;
uniform float uTime;
uniform vec3 uColor;
uniform float uMode; // 0 = block, 1 = allow, 2 = approve

void main() {
  float xDist = abs(vUv.x - 0.5) * 2.0;
  float yFade = smoothstep(0.0, 0.14, vUv.y) * smoothstep(1.0, 0.86, vUv.y);
  float core = exp(-xDist * xDist * 28.0);
  float halo = exp(-xDist * xDist * 4.5);

  float pulse = 0.76 + 0.24 * sin(vUv.y * 14.0 - uTime * (uMode < 0.5 ? 4.8 : 2.5));
  float scan = exp(-pow((vUv.y - fract(uTime * 0.42)) * 9.0, 2.0));
  float alpha = (core * 0.96 + halo * 0.34 * pulse + scan * core * 0.55) * yFade;

  vec3 col = mix(uColor, vec3(1.0), core * 0.55 + scan * 0.24);
  gl_FragColor = vec4(col, alpha);
}
`;

function createBracketShape(): THREE.Shape {
  const s = new THREE.Shape();
  s.moveTo(0.24, 1.02);
  s.lineTo(-0.14, 1.02);
  s.quadraticCurveTo(-0.24, 1.02, -0.24, 0.92);
  s.lineTo(-0.24, -0.92);
  s.quadraticCurveTo(-0.24, -1.02, -0.14, -1.02);
  s.lineTo(0.24, -1.02);
  s.lineTo(0.24, -0.8);
  s.lineTo(-0.02, -0.8);
  s.lineTo(-0.02, 0.8);
  s.lineTo(0.24, 0.8);
  s.closePath();
  return s;
}

/**
 * Luxury 3D Optical Boundary Instrument (Three.js r188):
 * - Avoids `transmission` multi-pass render-target viewport offset bugs on Retina DPR=2 displays
 *   by using single-pass physical smoked crystal (`clearcoat` + `iridescence` + `RoomEnvironment`).
 * - Dynamically scales camera distance from container aspect ratio so Agent -> Gate -> Upstream
 *   stays dead-center with balanced margins on desktop, split-pane, tablet, and mobile.
 * - Explicitly resets viewport/scissor before every frame.
 */
export function ThreeBoundaryStage({
  tone,
  agentLabel,
  upstreamLabel,
}: ThreeBoundaryStageProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const toneRef = useRef<BoundaryTone>(tone);
  const targetColorRef = useRef<THREE.Color>(new THREE.Color(hexForTone(tone)));
  const packetClockRef = useRef(0);
  const [webglOk] = useState<boolean>(canUseWebGL);

  useEffect(() => {
    toneRef.current = tone;
    targetColorRef.current.setHex(hexForTone(tone));
    packetClockRef.current = 0;
  }, [tone]);

  useEffect(() => {
    if (!webglOk) return;
    const host = hostRef.current;
    if (!host) return;

    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: 'high-performance',
    });
    renderer.setClearColor(0x000000, 0);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.32;
    renderer.domElement.className = styles.canvas ?? '';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    renderer.domElement.style.display = 'block';
    host.appendChild(renderer.domElement);

    const scene = new THREE.Scene();

    const pmrem = new THREE.PMREMGenerator(renderer);
    const roomEnv = new RoomEnvironment();
    const envTarget = pmrem.fromScene(roomEnv, 0.04);
    scene.environment = envTarget.texture;
    roomEnv.dispose();

    const camera = new THREE.PerspectiveCamera(32, 16 / 9, 0.1, 40);
    camera.position.set(0, 0.12, 7.2);
    camera.lookAt(0, 0, 0);

    // Three-point luxury studio lighting calibrated for dark anodized titanium + crystal
    const key = new THREE.DirectionalLight(0xffffff, 2.5);
    key.position.set(4.2, 5.5, 6);
    scene.add(key);

    const rim = new THREE.DirectionalLight(0xc2d8ff, 1.45);
    rim.position.set(-5.5, -2.0, -3.5);
    scene.add(rim);

    const coreLight = new THREE.PointLight(hexForTone(toneRef.current), 4.2, 10, 1.5);
    coreLight.position.set(0, 0, 1.5);
    scene.add(coreLight);

    const rig = new THREE.Group();
    scene.add(rig);

    const titaniumMat = new THREE.MeshStandardMaterial({
      color: 0x454b59,
      metalness: 0.95,
      roughness: 0.21,
      envMapIntensity: 1.7,
    });

    const bracketShape = createBracketShape();
    const bracketGeo = new THREE.ExtrudeGeometry(bracketShape, {
      depth: 0.24,
      bevelEnabled: true,
      bevelSegments: 4,
      steps: 1,
      bevelSize: 0.03,
      bevelThickness: 0.034,
    });
    bracketGeo.center();

    const leftBracket = new THREE.Mesh(bracketGeo, titaniumMat);
    leftBracket.position.set(-0.68, 0, 0);
    rig.add(leftBracket);

    const rightBracket = new THREE.Mesh(bracketGeo, titaniumMat);
    rightBracket.rotation.y = Math.PI;
    rightBracket.position.set(0.68, 0, 0);
    rig.add(rightBracket);

    // Single-pass smoked optical crystal slab (100% DPR-safe, zero viewport offset!)
    const slabGeo = new THREE.BoxGeometry(0.14, 1.94, 1.38);
    const slabMat = new THREE.MeshPhysicalMaterial({
      color: 0x111622,
      metalness: 0.14,
      roughness: 0.05,
      clearcoat: 1.0,
      clearcoatRoughness: 0.03,
      reflectivity: 1.0,
      iridescence: 0.42,
      iridescenceIOR: 1.32,
      transparent: true,
      opacity: 0.48,
      depthWrite: false,
      envMapIntensity: 2.3,
    });
    const glassSlab = new THREE.Mesh(slabGeo, slabMat);
    rig.add(glassSlab);

    // Razor-thin specular frame edges outlining the crystal slab
    const slabEdgesGeo = new THREE.EdgesGeometry(slabGeo);
    const slabEdgesMat = new THREE.LineBasicMaterial({
      color: 0xdbe6ff,
      transparent: true,
      opacity: 0.28,
    });
    const slabEdges = new THREE.LineSegments(slabEdgesGeo, slabEdgesMat);
    rig.add(slabEdges);

    // Custom GLSL volumetric seam filament inside the glass slab
    const seamUniforms = {
      uTime: { value: 0 },
      uColor: { value: new THREE.Color(hexForTone(toneRef.current)) },
      uMode: { value: 0 },
    };
    const seamGeo = new THREE.PlaneGeometry(0.24, 1.88);
    const seamMat = new THREE.ShaderMaterial({
      vertexShader: SEAM_VERT,
      fragmentShader: SEAM_FRAG,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      side: THREE.DoubleSide,
      uniforms: seamUniforms,
    });
    const seamPlane = new THREE.Mesh(seamGeo, seamMat);
    rig.add(seamPlane);

    // Machined baseline guide rail connecting Agent -> Gate -> Upstream
    const railGeo = new THREE.CylinderGeometry(0.011, 0.011, 5.2, 12);
    railGeo.rotateZ(Math.PI / 2);
    const railMat = new THREE.MeshStandardMaterial({
      color: 0x303645,
      metalness: 0.88,
      roughness: 0.3,
    });
    const rail = new THREE.Mesh(railGeo, railMat);
    rail.position.set(0, 0, -0.14);
    rig.add(rail);

    // Agent emitter ring (left) & Upstream receiver ring (right)
    const nodeRingGeo = new THREE.TorusGeometry(0.3, 0.022, 16, 48);
    const agentMat = new THREE.MeshStandardMaterial({
      color: 0xd0d7e6,
      metalness: 0.9,
      roughness: 0.2,
    });
    const agentRing = new THREE.Mesh(nodeRingGeo, agentMat);
    agentRing.position.set(-2.25, 0, 0);
    agentRing.rotation.y = Math.PI * 0.44;
    rig.add(agentRing);

    const upstreamMat = new THREE.MeshStandardMaterial({
      color: 0x2f3545,
      emissive: new THREE.Color(0x000000),
      metalness: 0.9,
      roughness: 0.22,
    });
    const upstreamRing = new THREE.Mesh(nodeRingGeo, upstreamMat);
    upstreamRing.position.set(2.25, 0, 0);
    upstreamRing.rotation.y = -Math.PI * 0.44;
    rig.add(upstreamRing);

    // Concentric machined gyro-rings
    const gyroOuterGeo = new THREE.TorusGeometry(1.3, 0.014, 14, 96);
    const gyroInnerGeo = new THREE.TorusGeometry(1.12, 0.01, 14, 96);
    const gyroMat = new THREE.MeshStandardMaterial({
      color: 0x8ec5ff,
      metalness: 0.9,
      roughness: 0.2,
      transparent: true,
      opacity: 0.14,
    });
    const gyroOuter = new THREE.Mesh(gyroOuterGeo, gyroMat);
    const gyroInner = new THREE.Mesh(gyroInnerGeo, gyroMat);
    rig.add(gyroOuter);
    rig.add(gyroInner);

    // Single-pass luminous optical packet orb (zero transmission bug!)
    const packetGeo = new THREE.IcosahedronGeometry(0.135, 4);
    const packetMat = new THREE.MeshPhysicalMaterial({
      color: 0xffffff,
      emissive: new THREE.Color(hexForTone(toneRef.current)),
      emissiveIntensity: 0.72,
      metalness: 0.15,
      roughness: 0.05,
      clearcoat: 1.0,
      reflectivity: 1.0,
    });
    const packet = new THREE.Mesh(packetGeo, packetMat);
    rig.add(packet);

    // Expanding concentric impact shockwave ring
    const shockGeo = new THREE.RingGeometry(0.14, 0.185, 64);
    const shockMat = new THREE.MeshBasicMaterial({
      color: hexForTone(toneRef.current),
      transparent: true,
      opacity: 0,
      side: THREE.DoubleSide,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    });
    const shockWave = new THREE.Mesh(shockGeo, shockMat);
    shockWave.rotation.y = Math.PI / 2;
    shockWave.position.set(-0.1, 0, 0);
    rig.add(shockWave);

    // Sparse depth dust points
    const pCount = 46;
    const pPos = new Float32Array(pCount * 3);
    for (let i = 0; i < pCount; i += 1) {
      pPos[i * 3] = (Math.random() - 0.5) * 8.5;
      pPos[i * 3 + 1] = (Math.random() - 0.5) * 4.0;
      pPos[i * 3 + 2] = -0.8 - Math.random() * 4.2;
    }
    const dustGeo = new THREE.BufferGeometry();
    dustGeo.setAttribute('position', new THREE.BufferAttribute(pPos, 3));
    const dustMat = new THREE.PointsMaterial({
      color: 0xe6edf8,
      size: 0.024,
      transparent: true,
      opacity: 0.32,
      sizeAttenuation: true,
    });
    const dust = new THREE.Points(dustGeo, dustMat);
    scene.add(dust);

    let viewW = 640;
    let viewH = 244;

    const resize = () => {
      const w = Math.max(1, Math.round(host.clientWidth));
      const h = Math.max(1, Math.round(host.clientHeight));
      viewW = w;
      viewH = h;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      renderer.setPixelRatio(dpr);
      renderer.setSize(w, h, false);
      renderer.setViewport(0, 0, w, h);
      renderer.setScissorTest(false);

      const aspect = w / h;
      camera.aspect = aspect;
      // Fit full Agent -> Gate -> Upstream assembly (width ~5.4, height ~2.9) cleanly at any viewport!
      const zForHeight = 3.78 / (2 * Math.tan(THREE.MathUtils.degToRad(16)));
      const zForWidth = 6.3 / (2 * Math.tan(THREE.MathUtils.degToRad(16)) * aspect);
      camera.position.set(0, 0.12, Math.max(zForHeight, zForWidth));
      camera.lookAt(0, 0, 0);
      camera.updateProjectionMatrix();
    };

    const pointer = { x: 0, y: 0, tx: 0, ty: 0 };
    const onMove = (e: PointerEvent) => {
      const r = host.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return;
      pointer.tx = ((e.clientX - r.left) / r.width - 0.5) * 2;
      pointer.ty = ((e.clientY - r.top) / r.height - 0.5) * 2;
    };
    const onLeave = () => {
      pointer.tx = 0;
      pointer.ty = 0;
    };

    const ro = new ResizeObserver(resize);
    ro.observe(host);
    host.addEventListener('pointermove', onMove, { passive: true });
    host.addEventListener('pointerleave', onLeave);
    resize();

    let visible = true;
    const io = new IntersectionObserver(
      (entries) => {
        visible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0 },
    );
    io.observe(host);

    let rafId = 0;
    let lastTime = performance.now();
    let elapsed = 0;

    const animate = (now: number) => {
      rafId = window.requestAnimationFrame(animate);
      const dt = Math.min(0.05, (now - lastTime) * 0.001);
      lastTime = now;
      if (!visible || document.hidden) return;

      elapsed += dt;
      packetClockRef.current += dt;
      const mode = toneRef.current;
      const modeNum = mode === 'block' ? 0 : mode === 'allow' ? 1 : 2;
      const targetCol = targetColorRef.current;

      pointer.x += (pointer.tx - pointer.x) * 0.06;
      pointer.y += (pointer.ty - pointer.y) * 0.06;

      rig.rotation.y = -0.22 + pointer.x * 0.22 + Math.sin(elapsed * 0.35) * 0.05;
      rig.rotation.x = 0.08 - pointer.y * 0.12 + Math.cos(elapsed * 0.28) * 0.025;

      coreLight.color.lerp(targetCol, 0.08);
      seamUniforms.uColor.value.lerp(targetCol, 0.08);
      seamUniforms.uTime.value = elapsed;
      seamUniforms.uMode.value += (modeNum - seamUniforms.uMode.value) * 0.08;
      packetMat.emissive.lerp(targetCol, 0.08);
      shockMat.color.lerp(targetCol, 0.12);
      gyroMat.color.lerp(targetCol, 0.08);

      const targetBracketX = mode === 'block' ? 0.54 : mode === 'allow' ? 0.84 : 0.68;
      leftBracket.position.x += (-targetBracketX - leftBracket.position.x) * 0.08;
      rightBracket.position.x += (targetBracketX - rightBracket.position.x) * 0.08;

      const targetGyroOpacity = mode === 'approve' ? 0.66 : mode === 'block' ? 0.18 : 0.12;
      gyroMat.opacity += (targetGyroOpacity - gyroMat.opacity) * 0.07;
      gyroOuter.rotation.z = elapsed * (mode === 'approve' ? 0.45 : 0.12);
      gyroOuter.rotation.x = 0.52 + Math.sin(elapsed * 0.4) * 0.16;
      gyroInner.rotation.y = -elapsed * (mode === 'approve' ? 0.68 : 0.16);
      gyroInner.rotation.x = -0.34;

      const cycle = packetClockRef.current % 2.8;
      if (mode === 'block') {
        if (cycle < 1.15) {
          const u = cycle / 1.15;
          const ease = u * u * (3 - 2 * u);
          packet.position.set(-2.22 + ease * 1.94, Math.sin(u * Math.PI) * 0.05, 0);
          packet.scale.setScalar(1.0);
          shockMat.opacity = 0;
        } else if (cycle < 1.85) {
          const u = (cycle - 1.15) / 0.7;
          packet.position.set(-0.28 - u * 1.05, -u * u * 0.45, u * 0.24);
          packet.scale.setScalar(Math.max(0.25, 1.0 - u * 0.55));
          shockWave.scale.setScalar(1 + u * 4.8);
          shockMat.opacity = (1 - u) * 0.85;
        } else {
          const u = (cycle - 1.85) / 0.95;
          packet.position.set(-1.33 - u * 0.28, -0.45 - u * 0.14, 0.24);
          packet.scale.setScalar(Math.max(0.01, (1 - u) * 0.45));
          shockMat.opacity = 0;
        }
        upstreamMat.emissive.lerp(new THREE.Color(0x000000), 0.1);
        upstreamMat.emissiveIntensity = 0;
      } else if (mode === 'allow') {
        const u = Math.min(1, cycle / 2.2);
        const ease = u < 0.5 ? 2 * u * u : 1 - Math.pow(-2 * u + 2, 2) / 2;
        packet.position.set(-2.22 + ease * 4.46, Math.sin(u * Math.PI * 2) * 0.07, 0);
        const fadeOut = cycle > 2.2 ? Math.max(0.01, 1 - (cycle - 2.2) / 0.6) : 1;
        packet.scale.setScalar(fadeOut);
        if (u > 0.46 && u < 0.75) {
          const p = (u - 0.46) / 0.29;
          shockWave.scale.setScalar(1 + p * 3.6);
          shockMat.opacity = (1 - p) * 0.45;
        } else {
          shockMat.opacity = 0;
        }
        upstreamMat.emissive.lerp(targetCol, 0.1);
        upstreamMat.emissiveIntensity = u > 0.6 ? 0.95 * (1 - Math.abs(u - 0.88)) : 0.22;
      } else {
        const arrive = Math.min(1, packetClockRef.current / 0.9);
        const ease = 1 - Math.pow(1 - arrive, 3);
        const hoverY = Math.sin(elapsed * 2.2) * 0.1;
        const hoverZ = Math.cos(elapsed * 1.4) * 0.14;
        packet.position.set(-2.2 * (1 - ease) - 0.02 * ease, hoverY * ease, hoverZ * ease);
        packet.scale.setScalar(1.0 + Math.sin(elapsed * 3.2) * 0.05);
        shockWave.scale.setScalar(2.3 + Math.sin(elapsed * 2.4) * 0.32);
        shockMat.opacity = 0.22;
        upstreamMat.emissive.lerp(targetCol, 0.05);
        upstreamMat.emissiveIntensity = 0.18 + Math.sin(elapsed * 2.2) * 0.08;
      }

      agentRing.rotation.z = elapsed * 0.22;
      upstreamRing.rotation.z = -elapsed * 0.22;
      dust.rotation.y = elapsed * 0.025 + pointer.x * 0.06;

      renderer.setViewport(0, 0, viewW, viewH);
      renderer.render(scene, camera);
    };
    rafId = window.requestAnimationFrame(animate);

    return () => {
      window.cancelAnimationFrame(rafId);
      io.disconnect();
      ro.disconnect();
      host.removeEventListener('pointermove', onMove);
      host.removeEventListener('pointerleave', onLeave);
      bracketGeo.dispose();
      titaniumMat.dispose();
      slabGeo.dispose();
      slabMat.dispose();
      slabEdgesGeo.dispose();
      slabEdgesMat.dispose();
      seamGeo.dispose();
      seamMat.dispose();
      railGeo.dispose();
      railMat.dispose();
      nodeRingGeo.dispose();
      agentMat.dispose();
      upstreamMat.dispose();
      gyroOuterGeo.dispose();
      gyroInnerGeo.dispose();
      gyroMat.dispose();
      packetGeo.dispose();
      packetMat.dispose();
      shockGeo.dispose();
      shockMat.dispose();
      dustGeo.dispose();
      dustMat.dispose();
      envTarget.dispose();
      pmrem.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === host) {
        host.removeChild(renderer.domElement);
      }
    };
  }, [webglOk]);

  return (
    <div className={styles.stage} data-tone={tone}>
      {webglOk ? (
        <div ref={hostRef} className={styles.canvasHost} aria-hidden="true" />
      ) : (
        <div className={styles.fallbackStage} aria-hidden="true">
          <div className={styles.fallbackBracket} />
          <div className={styles.fallbackSeam} />
          <div className={styles.fallbackBracketRight} />
        </div>
      )}

      <div className={styles.cornerLeft}>
        <span className={styles.cornerKicker}>Agent</span>
        <code className={styles.cornerValue}>{agentLabel}</code>
      </div>

      <div className={styles.cornerRight}>
        <span className={styles.cornerKicker}>Upstream</span>
        <code className={styles.cornerValue} data-tone={tone}>
          {upstreamLabel}
        </code>
      </div>

      <span className={styles.stageMark} aria-hidden="true">
        Optical seam · Real-time 3D
      </span>
    </div>
  );
}
