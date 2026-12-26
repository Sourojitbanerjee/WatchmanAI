import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import type { CapabilityStatus } from '../../data/capabilities';
import { prefersReducedMotion } from '../../lib/gsapEngine';
import styles from './ThreeCapabilityCore.module.css';

interface ThreeCapabilityCoreProps {
  status: CapabilityStatus;
}

function accentForStatus(status: CapabilityStatus): number {
  switch (status) {
    case 'implemented':
      return 0x30d158;
    case 'opt-in':
      return 0x409cff;
    case 'partial':
      return 0xffd043;
    case 'conditional':
      return 0xc6d0e0;
  }
}

function captionForStatus(status: CapabilityStatus): string {
  switch (status) {
    case 'implemented':
      return 'Continuous seal · Default';
    case 'opt-in':
      return 'Locked aperture · Opt-in';
    case 'partial':
      return 'Open segment · Partial';
    case 'conditional':
      return 'OS-coupled · Conditional';
  }
}

function createShieldArcShape(innerR: number, outerR: number, startAngle: number, endAngle: number): THREE.Shape {
  const s = new THREE.Shape();
  s.absarc(0, 0, outerR, startAngle, endAngle, false);
  s.absarc(0, 0, innerR, endAngle, startAngle, true);
  s.closePath();
  return s;
}

function createOctaCoreShape(radius: number): THREE.Shape {
  const s = new THREE.Shape();
  const sides = 8;
  for (let i = 0; i < sides; i += 1) {
    const a = (i / sides) * Math.PI * 2 + Math.PI / 8;
    const x = Math.cos(a) * radius;
    const y = Math.sin(a) * radius;
    if (i === 0) s.moveTo(x, y);
    else s.lineTo(x, y);
  }
  s.closePath();
  return s;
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
 * Luxury Architectural Watchman Enclave Sculpture:
 * - Single-pass PBR dark anodized titanium + smoked optical crystal wafer (zero DPR viewport bugs)
 * - Concentric heavy CNC-chamfered shield brackets flanking a faceted silicon-enclave octagon
 * - Recessed status light fillets strictly parented inside each bracket group (0.000 misalignment)
 * - Precision horology bezel ring (r=1.48) with 12 milled radial index ticks clearing all states
 * - Strictly separated flex layout so the caption NEVER overlaps the 3D geometry.
 */
export function ThreeCapabilityCore({ status }: ThreeCapabilityCoreProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const statusRef = useRef<CapabilityStatus>(status);
  const targetColorRef = useRef<THREE.Color>(new THREE.Color(accentForStatus(status)));
  const [webglOk] = useState<boolean>(canUseWebGL);

  useEffect(() => {
    statusRef.current = status;
    targetColorRef.current.setHex(accentForStatus(status));
  }, [status]);

  useEffect(() => {
    if (!webglOk) return;
    const host = hostRef.current;
    if (!host) return;

    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: 'low-power',
    });
    renderer.setClearColor(0x000000, 0);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.35;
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

    const camera = new THREE.PerspectiveCamera(28, 4 / 3, 0.1, 30);
    camera.position.set(0, 0.18, 6.2);
    camera.lookAt(0, 0, 0);

    const key = new THREE.DirectionalLight(0xffffff, 2.5);
    key.position.set(4, 5, 6);
    scene.add(key);

    const rim = new THREE.DirectionalLight(0xc2d8ff, 1.35);
    rim.position.set(-4.5, -2.5, -2.5);
    scene.add(rim);

    const coreLight = new THREE.PointLight(accentForStatus(statusRef.current), 3.6, 8, 1.6);
    coreLight.position.set(0, 0, 1.4);
    scene.add(coreLight);

    const rig = new THREE.Group();
    scene.add(rig);

    const titaniumMat = new THREE.MeshStandardMaterial({
      color: 0x3f4552,
      metalness: 0.95,
      roughness: 0.22,
      envMapIntensity: 1.75,
    });

    const darkSteelMat = new THREE.MeshStandardMaterial({
      color: 0x1c2029,
      metalness: 0.92,
      roughness: 0.28,
      envMapIntensity: 1.5,
    });

    const accentMat = new THREE.MeshStandardMaterial({
      color: accentForStatus(statusRef.current),
      emissive: new THREE.Color(accentForStatus(statusRef.current)),
      emissiveIntensity: 0.9,
      metalness: 0.45,
      roughness: 0.18,
    });

    // 1. Central precision-machined octagonal enclave monolith
    const waferGeo = new THREE.ExtrudeGeometry(createOctaCoreShape(0.68), {
      depth: 0.22,
      bevelEnabled: true,
      bevelSegments: 4,
      steps: 1,
      bevelSize: 0.045,
      bevelThickness: 0.045,
    });
    waferGeo.center();
    const wafer = new THREE.Mesh(waferGeo, darkSteelMat);
    rig.add(wafer);

    // Subtle crystal cover plate sitting flush on the enclave face
    const faceGeo = new THREE.ExtrudeGeometry(createOctaCoreShape(0.5), {
      depth: 0.04,
      bevelEnabled: true,
      bevelSegments: 2,
      steps: 1,
      bevelSize: 0.015,
      bevelThickness: 0.015,
    });
    faceGeo.center();
    const faceMat = new THREE.MeshPhysicalMaterial({
      color: 0x151b28,
      metalness: 0.2,
      roughness: 0.05,
      clearcoat: 1.0,
      clearcoatRoughness: 0.02,
      iridescence: 0.35,
      transparent: true,
      opacity: 0.72,
      envMapIntensity: 2.2,
    });
    const frontFace = new THREE.Mesh(faceGeo, faceMat);
    frontFace.position.z = 0.155;
    rig.add(frontFace);

    const backFace = new THREE.Mesh(faceGeo, faceMat);
    backFace.position.z = -0.155;
    rig.add(backFace);

    // Glowing vertical Watchman precision seam kissing flush with front & rear sapphire faces
    const seamGeo = new THREE.BoxGeometry(0.036, 0.76, 0.38);
    const seamBar = new THREE.Mesh(seamGeo, accentMat);
    rig.add(seamBar);

    // Crisp hairline specular edge around the enclave octagon
    const waferEdgesGeo = new THREE.EdgesGeometry(waferGeo, 18);
    const waferEdgesMat = new THREE.LineBasicMaterial({
      color: 0xe6ecf8,
      transparent: true,
      opacity: 0.24,
    });
    const waferEdges = new THREE.LineSegments(waferEdgesGeo, waferEdgesMat);
    rig.add(waferEdges);

    // 2. Concentric CNC titanium shield brackets (only center Z so arc origin stays at 0,0!)
    const archShape = createShieldArcShape(0.90, 1.12, Math.PI * 0.64, Math.PI * 1.36);
    const archGeo = new THREE.ExtrudeGeometry(archShape, {
      depth: 0.2,
      bevelEnabled: true,
      bevelSegments: 3,
      steps: 1,
      bevelSize: 0.024,
      bevelThickness: 0.028,
    });
    archGeo.translate(0, 0, -0.1);

    const archEdgesGeo = new THREE.EdgesGeometry(archGeo, 22);
    const archEdgesMat = new THREE.LineBasicMaterial({
      color: 0xdce6fa,
      transparent: true,
      opacity: 0.18,
    });

    // Recessed luminous fillet hugs the beveled inner titanium wall (0.90 - 0.024 = 0.876)
    const filletGeo = new THREE.TorusGeometry(0.862, 0.014, 12, 64, Math.PI * 0.66);

    const leftGroup = new THREE.Group();
    const leftArch = new THREE.Mesh(archGeo, titaniumMat);
    const leftArchEdges = new THREE.LineSegments(archEdgesGeo, archEdgesMat);
    const leftFillet = new THREE.Mesh(filletGeo, accentMat);
    leftFillet.rotation.z = Math.PI * 0.67;
    leftGroup.add(leftArch, leftArchEdges, leftFillet);
    rig.add(leftGroup);

    const rightGroup = new THREE.Group();
    rightGroup.rotation.z = Math.PI;
    const rightArch = new THREE.Mesh(archGeo, titaniumMat);
    const rightArchEdges = new THREE.LineSegments(archEdgesGeo, archEdgesMat);
    const rightFillet = new THREE.Mesh(filletGeo, accentMat);
    rightFillet.rotation.z = Math.PI * 0.67;
    rightGroup.add(rightArch, rightArchEdges, rightFillet);
    rig.add(rightGroup);

    // 3. Machined horology calibration bezel ring (r=1.48) with 12 micro-detent ticks
    const bezelGroup = new THREE.Group();
    const bezelGeo = new THREE.TorusGeometry(1.48, 0.02, 16, 96);
    const bezelMat = new THREE.MeshStandardMaterial({
      color: 0x565e70,
      metalness: 0.95,
      roughness: 0.24,
      envMapIntensity: 1.5,
    });
    const bezelRing = new THREE.Mesh(bezelGeo, bezelMat);
    bezelGroup.add(bezelRing);

    const tickGeo = new THREE.BoxGeometry(0.022, 0.09, 0.038);
    for (let i = 0; i < 12; i += 1) {
      const a = (i / 12) * Math.PI * 2;
      const tick = new THREE.Mesh(tickGeo, i % 3 === 0 ? accentMat : bezelMat);
      tick.position.set(Math.cos(a) * 1.44, Math.sin(a) * 1.44, 0);
      tick.rotation.z = a + Math.PI / 2;
      bezelGroup.add(tick);
    }
    rig.add(bezelGroup);

    let viewW = 280;
    let viewH = 210;

    const resize = () => {
      const w = Math.max(1, Math.round(host.clientWidth));
      const h = Math.max(1, Math.round(host.clientHeight));
      viewW = w;
      viewH = h;
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setSize(w, h, false);
      renderer.setViewport(0, 0, w, h);
      renderer.setScissorTest(false);

      const aspect = w / h;
      camera.aspect = aspect;
      // Fit outer bezel diameter (~3.00) cleanly with generous breathing room around all edges
      const zForH = 3.68 / (2 * Math.tan(THREE.MathUtils.degToRad(14)));
      const zForW = 3.88 / (2 * Math.tan(THREE.MathUtils.degToRad(14)) * aspect);
      camera.position.set(0, 0.14, Math.max(zForH, zForW));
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
    let last = performance.now();
    let t = 0;

    const tick = (now: number) => {
      rafId = window.requestAnimationFrame(tick);
      const dt = Math.min(0.05, (now - last) * 0.001);
      last = now;
      if (!visible || document.hidden) return;
      t += dt;

      const target = targetColorRef.current;
      coreLight.color.lerp(target, 0.08);
      accentMat.color.lerp(target, 0.08);
      accentMat.emissive.lerp(target, 0.08);

      pointer.x += (pointer.tx - pointer.x) * 0.06;
      pointer.y += (pointer.ty - pointer.y) * 0.06;

      const st = statusRef.current;
      rig.rotation.y = -0.34 + pointer.x * 0.36 + Math.sin(t * 0.35) * 0.14;
      rig.rotation.x = 0.14 - pointer.y * 0.24 + Math.cos(t * 0.26) * 0.06;

      // Physical shield spacing reflects real coverage status honestly (stays inside r=1.39 ticks!)
      const leftTargetX = st === 'opt-in' ? 0.08 : 0;
      const rightTargetX = st === 'partial' ? 0.19 : st === 'opt-in' ? -0.08 : 0;
      leftGroup.position.x += (leftTargetX - leftGroup.position.x) * 0.08;
      rightGroup.position.x += (rightTargetX - rightGroup.position.x) * 0.08;

      rightFillet.visible = st !== 'partial';
      bezelGroup.rotation.z = t * (st === 'implemented' ? 0.14 : st === 'opt-in' ? 0.08 : 0.22);
      bezelGroup.rotation.x = st === 'conditional' ? 0.34 + Math.sin(t * 0.4) * 0.1 : Math.sin(t * 0.28) * 0.06;
      wafer.rotation.z = Math.sin(t * 0.35) * 0.04;
      frontFace.rotation.z = wafer.rotation.z;
      backFace.rotation.z = wafer.rotation.z;
      waferEdges.rotation.z = wafer.rotation.z;

      renderer.setViewport(0, 0, viewW, viewH);
      renderer.render(scene, camera);
    };
    rafId = window.requestAnimationFrame(tick);

    return () => {
      window.cancelAnimationFrame(rafId);
      io.disconnect();
      ro.disconnect();
      host.removeEventListener('pointermove', onMove);
      host.removeEventListener('pointerleave', onLeave);
      waferGeo.dispose();
      faceGeo.dispose();
      seamGeo.dispose();
      waferEdgesGeo.dispose();
      waferEdgesMat.dispose();
      archGeo.dispose();
      archEdgesGeo.dispose();
      archEdgesMat.dispose();
      filletGeo.dispose();
      bezelGeo.dispose();
      tickGeo.dispose();
      titaniumMat.dispose();
      darkSteelMat.dispose();
      bezelMat.dispose();
      faceMat.dispose();
      accentMat.dispose();
      envTarget.dispose();
      pmrem.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === host) {
        host.removeChild(renderer.domElement);
      }
    };
  }, [webglOk]);

  return (
    <div className={styles.wrap} data-status={status}>
      <div className={styles.stageBox}>
        {webglOk ? (
          <div ref={hostRef} className={styles.canvasHost} aria-hidden="true" />
        ) : (
          <div className={styles.fallback} aria-hidden="true">
            <div className={styles.fallbackRing} />
            <div className={styles.fallbackCore} />
          </div>
        )}
      </div>
      <span className={styles.caption}>{captionForStatus(status)}</span>
    </div>
  );
}
