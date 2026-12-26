import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { prefersReducedMotion } from '../../lib/gsapEngine';
import styles from './ThreeBoundaryScene.module.css';

interface ThreeBoundarySceneProps {
  /** Subtle illumination tint matching the active verdict outcome. */
  tone: 'block' | 'allow' | 'approve';
}

function hexForTone(tone: 'block' | 'allow' | 'approve'): number {
  switch (tone) {
    case 'block':
      return 0xf05d67;
    case 'allow':
      return 0x34d399;
    case 'approve':
      return 0x6cb6ff;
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
 * Lightweight Three.js architectural scene on pure #000000:
 * renders delicate dark smoked-titanium orbital rings, sparse calibrated depth points,
 * and a hair-thin optical seam plane reacting subtly to pointer parallax and verdict tone.
 */
export function ThreeBoundaryScene({ tone }: ThreeBoundarySceneProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const initialToneRef = useRef(tone);
  const targetColorRef = useRef<THREE.Color>(new THREE.Color(hexForTone(tone)));
  const [webglOk] = useState<boolean>(canUseWebGL);

  useEffect(() => {
    targetColorRef.current.setHex(hexForTone(tone));
  }, [tone]);

  useEffect(() => {
    if (!webglOk) return;
    const container = containerRef.current;
    if (!container) return;

    const renderer = new THREE.WebGLRenderer({
      alpha: true,
      antialias: true,
      powerPreference: 'low-power',
    });

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
    renderer.setClearColor(0x000000, 0);
    renderer.domElement.className = styles.canvas ?? '';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 100);
    camera.position.set(0, 0, 11);

    const ambient = new THREE.AmbientLight(0xffffff, 0.25);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0xeef4ff, 1.45);
    keyLight.position.set(5, 6, 8);
    scene.add(keyLight);

    const initHex = hexForTone(initialToneRef.current);
    const tintLight = new THREE.PointLight(initHex, 5.5, 22, 1.6);
    tintLight.position.set(2.2, 0.2, 3.5);
    scene.add(tintLight);

    const rig = new THREE.Group();
    rig.position.set(1.6, 0, -1.2);
    scene.add(rig);

    const outerRingGeo = new THREE.TorusGeometry(3.55, 0.012, 16, 128);
    const ringMat = new THREE.MeshStandardMaterial({
      color: 0xffffff,
      metalness: 0.9,
      roughness: 0.25,
      transparent: true,
      opacity: 0.18,
    });
    const outerRing = new THREE.Mesh(outerRingGeo, ringMat);
    outerRing.rotation.x = Math.PI * 0.36;
    outerRing.rotation.y = -Math.PI * 0.14;
    rig.add(outerRing);

    const innerRingGeo = new THREE.TorusGeometry(2.65, 0.008, 12, 96);
    const innerRingMat = new THREE.MeshStandardMaterial({
      color: 0x6cb6ff,
      metalness: 0.85,
      roughness: 0.28,
      transparent: true,
      opacity: 0.26,
    });
    const innerRing = new THREE.Mesh(innerRingGeo, innerRingMat);
    innerRing.rotation.x = -Math.PI * 0.28;
    innerRing.rotation.y = Math.PI * 0.18;
    rig.add(innerRing);

    const seamGeo = new THREE.PlaneGeometry(0.018, 5.2);
    const seamMat = new THREE.MeshBasicMaterial({
      color: initHex,
      transparent: true,
      opacity: 0.14,
    });
    const seamLine = new THREE.Mesh(seamGeo, seamMat);
    seamLine.position.set(0.35, 0, -0.6);
    rig.add(seamLine);

    const count = 88;
    const positions = new Float32Array(count * 3);
    for (let i = 0; i < count; i += 1) {
      const r = 2.8 + Math.random() * 5.2;
      const theta = Math.random() * Math.PI * 2;
      const z = (Math.random() - 0.5) * 6;
      positions[i * 3] = Math.cos(theta) * r;
      positions[i * 3 + 1] = Math.sin(theta) * r * 0.65;
      positions[i * 3 + 2] = z;
    }
    const ptsGeo = new THREE.BufferGeometry();
    ptsGeo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
    const ptsMat = new THREE.PointsMaterial({
      color: 0xffffff,
      size: 0.032,
      transparent: true,
      opacity: 0.26,
      sizeAttenuation: true,
    });
    const pts = new THREE.Points(ptsGeo, ptsMat);
    rig.add(pts);

    const resize = () => {
      const w = Math.max(1, container.clientWidth);
      const h = Math.max(1, container.clientHeight);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    };

    const mouse = { x: 0, y: 0, tx: 0, ty: 0 };
    const onMove = (e: PointerEvent) => {
      const rect = container.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      mouse.tx = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      mouse.ty = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    };

    const ro = new ResizeObserver(resize);
    ro.observe(container);
    window.addEventListener('pointermove', onMove, { passive: true });
    resize();

    let visible = true;
    const io = new IntersectionObserver(
      (entries) => {
        visible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0 },
    );
    io.observe(container);

    let rafId = 0;
    const clock = new THREE.Clock();

    const animate = () => {
      rafId = window.requestAnimationFrame(animate);
      if (!visible || document.hidden) return;

      const t = clock.getElapsedTime();
      mouse.x += (mouse.tx - mouse.x) * 0.04;
      mouse.y += (mouse.ty - mouse.y) * 0.04;

      tintLight.color.lerp(targetColorRef.current, 0.05);
      seamMat.color.lerp(targetColorRef.current, 0.05);

      rig.rotation.y = mouse.x * 0.16 + Math.sin(t * 0.18) * 0.06;
      rig.rotation.x = -mouse.y * 0.08 + Math.cos(t * 0.14) * 0.04;

      outerRing.rotation.z = t * 0.055;
      innerRing.rotation.z = -t * 0.085;
      pts.rotation.z = t * 0.015;

      renderer.render(scene, camera);
    };
    rafId = window.requestAnimationFrame(animate);

    return () => {
      window.cancelAnimationFrame(rafId);
      io.disconnect();
      ro.disconnect();
      window.removeEventListener('pointermove', onMove);
      outerRingGeo.dispose();
      ringMat.dispose();
      innerRingGeo.dispose();
      innerRingMat.dispose();
      seamGeo.dispose();
      seamMat.dispose();
      ptsGeo.dispose();
      ptsMat.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [webglOk]);

  if (!webglOk) {
    return (
      <div className={styles.layer} aria-hidden="true">
        <div className={styles.fallback} />
      </div>
    );
  }

  return <div ref={containerRef} className={styles.layer} aria-hidden="true" />;
}
