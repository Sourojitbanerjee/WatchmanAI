import { useEffect, useRef, useState } from 'react';
import { Mesh, Program, Renderer, Triangle } from 'ogl';
import { prefersReducedMotion } from '../../lib/gsapEngine';
import styles from './OglAuraCanvas.module.css';

interface OglAuraCanvasProps {
  tone: 'block' | 'allow' | 'approve';
}

const VERTEX_SHADER = /* glsl */ `
attribute vec2 position;
attribute vec2 uv;
varying vec2 vUv;

void main() {
  vUv = uv;
  gl_Position = vec4(position, 0.0, 1.0);
}
`;

/**
 * Pure obsidian-platinum silk caustic shader (OGL).
 * Deliberately free of full-screen red/brown washes so frosted glass always reads
 * like crisp Apple Space-Black crystal instead of muddy mauve/burgundy.
 */
const FRAGMENT_SHADER = /* glsl */ `
precision highp float;

varying vec2 vUv;
uniform vec2 uResolution;
uniform float uTime;
uniform vec2 uMouse;
uniform vec3 uAccent;

float hash21(vec2 p) {
  p = fract(p * vec2(123.34, 456.21));
  p += dot(p, p + 45.32);
  return fract(p.x * p.y);
}

float silkWave(vec2 p, float t) {
  float w = 0.0;
  vec2 q = p;
  for (int i = 0; i < 4; i++) {
    float fi = float(i + 1);
    float angle = 0.42 * fi;
    mat2 rot = mat2(cos(angle), -sin(angle), sin(angle), cos(angle));
    q = rot * q;
    w += sin(q.x * (1.8 + fi * 0.52) + t * (0.26 + fi * 0.07) + cos(q.y * 1.5 - t * 0.2)) / fi;
  }
  return w;
}

void main() {
  vec2 uv = vUv;
  float aspect = uResolution.x / max(uResolution.y, 1.0);
  vec2 p = (uv - 0.5) * vec2(aspect, 1.0);

  vec2 mouseShift = (uMouse - 0.5) * vec2(aspect, 1.0) * 0.14;
  vec2 focus = vec2(0.28 * aspect, 0.04) + mouseShift;

  float t = uTime * 0.42;
  float f = silkWave(p * 1.12 - mouseShift * 0.6, t);
  float ridge = smoothstep(0.06, 1.28, abs(f));
  float specular = pow(max(0.0, 1.0 - abs(f * 0.85)), 4.2);

  // Neutral deep titanium-obsidian canvas (#06070a)
  vec3 base = vec3(0.022, 0.024, 0.030);

  // Pure ice-platinum liquid caustics shining cleanly behind smoked Liquid Glass
  vec3 platinum = vec3(0.78, 0.82, 0.90);
  vec3 col = base + platinum * (0.046 * (1.0 - ridge) + 0.074 * specular);

  // Sculpted diagonal studio light ribbons (pure silver/steel)
  float bandA = exp(-pow((p.y + p.x * 0.32 - 0.15 + f * 0.10) * 3.0, 2.0));
  float bandB = exp(-pow((p.y - p.x * 0.40 + 0.18 - f * 0.08) * 3.8, 2.0));
  col += platinum * bandA * 0.092;
  col += vec3(0.92, 0.94, 0.99) * bandB * 0.068;

  // Ultra-subtle cool tonal whisper (zero red/mauve fog over black)
  float dist = length(p - focus);
  float halo = exp(-dist * dist * 2.6);
  col += uAccent * halo * 0.048;

  // Quiet left scrim so hero display headline sits on calm obsidian
  float copyScrim = smoothstep(-0.75 * aspect, 0.16 * aspect, p.x);
  col = mix(base * 0.86, col, 0.30 + 0.70 * copyScrim);

  // Soft bottom fade into page canvas (#07080a)
  float bottomFade = smoothstep(0.0, 0.24, uv.y);
  col = mix(vec3(0.027, 0.031, 0.039), col, bottomFade);

  // Anti-banding dither
  col += (hash21(gl_FragCoord.xy) - 0.5) * 0.0055;

  gl_FragColor = vec4(col, 1.0);
}
`;

// Keep BLOCK background steel-silver/ice-blue so the frosted glass card never turns plum-brown!
function rgbForTone(tone: 'block' | 'allow' | 'approve'): [number, number, number] {
  switch (tone) {
    case 'block':
      return [0.68, 0.73, 0.84]; // pure smoked titanium silver (crimson lives strictly inside the 3D seam & badge)
    case 'allow':
      return [0.20, 0.82, 0.52]; // crisp emerald whisper
    case 'approve':
      return [0.28, 0.60, 1.0];  // crisp optical sapphire whisper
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

export function OglAuraCanvas({ tone }: OglAuraCanvasProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const targetAccentRef = useRef<[number, number, number]>(rgbForTone(tone));
  const [webglOk] = useState<boolean>(canUseWebGL);

  useEffect(() => {
    targetAccentRef.current = rgbForTone(tone);
  }, [tone]);

  useEffect(() => {
    if (!webglOk) return;
    const host = hostRef.current;
    if (!host) return;

    let renderer: Renderer | null = null;
    try {
      renderer = new Renderer({
        dpr: Math.min(window.devicePixelRatio || 1, 1.5),
        alpha: false,
        antialias: false,
        depth: false,
        powerPreference: 'low-power',
      });
    } catch {
      return;
    }

    const gl = renderer.gl;
    gl.clearColor(0.022, 0.024, 0.030, 1);
    gl.canvas.className = styles.canvas ?? '';
    host.appendChild(gl.canvas);

    const geometry = new Triangle(gl);
    const currentAccent: [number, number, number] = [...targetAccentRef.current];
    const program = new Program(gl, {
      vertex: VERTEX_SHADER,
      fragment: FRAGMENT_SHADER,
      uniforms: {
        uTime: { value: 0 },
        uResolution: { value: [host.clientWidth || 1, host.clientHeight || 1] },
        uMouse: { value: [0.68, 0.52] },
        uAccent: { value: currentAccent },
      },
    });
    const mesh = new Mesh(gl, { geometry, program });

    const resize = () => {
      if (!renderer) return;
      const w = Math.max(1, host.clientWidth);
      const h = Math.max(1, host.clientHeight);
      renderer.setSize(w, h);
      program.uniforms.uResolution.value = [gl.drawingBufferWidth, gl.drawingBufferHeight];
    };

    const mouse = { x: 0.68, y: 0.52, tx: 0.68, ty: 0.52 };
    const onMove = (e: PointerEvent) => {
      const rect = host.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      mouse.tx = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
      mouse.ty = Math.min(1, Math.max(0, 1 - (e.clientY - rect.top) / rect.height));
    };

    const ro = new ResizeObserver(resize);
    ro.observe(host);
    window.addEventListener('pointermove', onMove, { passive: true });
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
    const start = performance.now();
    const render = (now: number) => {
      rafId = window.requestAnimationFrame(render);
      if (!visible || document.hidden || !renderer) return;

      mouse.x += (mouse.tx - mouse.x) * 0.045;
      mouse.y += (mouse.ty - mouse.y) * 0.045;

      const t = targetAccentRef.current;
      currentAccent[0] += (t[0] - currentAccent[0]) * 0.05;
      currentAccent[1] += (t[1] - currentAccent[1]) * 0.05;
      currentAccent[2] += (t[2] - currentAccent[2]) * 0.05;

      program.uniforms.uTime.value = (now - start) * 0.001;
      program.uniforms.uMouse.value = [mouse.x, mouse.y];
      program.uniforms.uAccent.value = currentAccent;
      renderer.render({ scene: mesh });
    };
    rafId = window.requestAnimationFrame(render);

    return () => {
      window.cancelAnimationFrame(rafId);
      io.disconnect();
      ro.disconnect();
      window.removeEventListener('pointermove', onMove);
      geometry.remove();
      program.remove();
      if (gl.canvas.parentNode === host) {
        host.removeChild(gl.canvas);
      }
      gl.getExtension('WEBGL_lose_context')?.loseContext();
    };
  }, [webglOk]);

  return (
    <div ref={hostRef} className={styles.layer} aria-hidden="true">
      {!webglOk && <div className={styles.fallback} data-tone={tone} />}
    </div>
  );
}
