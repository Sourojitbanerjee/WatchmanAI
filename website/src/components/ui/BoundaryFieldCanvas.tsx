import { useEffect, useRef, useState } from 'react';
import { useReducedMotion } from 'motion/react';
import styles from './BoundaryFieldCanvas.module.css';

interface BoundaryFieldCanvasProps {
  /** Subtle tint cue tied to the active hero verdict ('block' | 'allow' | 'approve'). */
  tone: 'block' | 'allow' | 'approve';
}

const VERT_SRC = `
attribute vec2 a_pos;
void main() {
  gl_Position = vec4(a_pos, 0.0, 1.0);
}
`;

/**
 * Restrained smoked-obsidian architectural shader field:
 * renders a razor-thin vertical refraction seam (matching the Watchman mark),
 * faint machined horizon falloff, and ultra-subtle grain — zero neon blobs.
 */
const FRAG_SRC = `
precision mediump float;
uniform vec2 u_res;
uniform float u_time;
uniform vec2 u_mouse;
uniform vec3 u_tint;

float hash(vec2 p) {
  return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453123);
}

void main() {
  vec2 uv = gl_FragCoord.xy / max(u_res, vec2(1.0));
  vec2 p = uv - 0.5;
  float aspect = u_res.x / max(u_res.y, 1.0);
  p.x *= aspect;

  // Base smoked obsidian gradient
  vec3 base = vec3(0.052, 0.054, 0.060);

  // Subtle architectural light pool behind the right-side boundary instrument
  vec2 lightCenter = mix(vec2(0.24 * aspect, 0.02), (u_mouse - 0.5) * vec2(aspect, 1.0), 0.22);
  float distLight = length(p - lightCenter);
  float pool = exp(-distLight * distLight * 2.1);

  // Precision vertical boundary seam dividing copy plane from inspection instrument
  float seamX = -0.095 * aspect;
  float dSeam = abs(p.x - seamX);
  float seamHair = smoothstep(0.0028, 0.0, dSeam);
  float seamGlow = exp(-dSeam * 14.0) * (0.45 + 0.12 * sin(uv.y * 12.0 - u_time * 0.55));

  // Subtle travelling scan band along the boundary plane
  float scanY = fract(u_time * 0.055);
  float scanBand = exp(-pow((uv.y - scanY) * 18.0, 2.0)) * exp(-dSeam * 5.0);

  // Fine horizontal datum line
  float dHorizon = abs(uv.y - 0.5);
  float horizonLine = smoothstep(0.0018, 0.0, dHorizon) * smoothstep(0.85, 0.18, abs(p.x - seamX));

  vec3 col = base;
  col += u_tint * pool * 0.095;
  col += vec3(0.85, 0.88, 0.92) * seamHair * 0.08;
  col += u_tint * seamGlow * 0.055;
  col += u_tint * scanBand * 0.085;
  col += vec3(0.80, 0.82, 0.86) * horizonLine * 0.028;

  // Gentle micro-dither to prevent 8-bit dark gradient banding
  col += (hash(gl_FragCoord.xy) - 0.5) * 0.008;

  gl_FragColor = vec4(col, 1.0);
}
`;

function tintForTone(tone: 'block' | 'allow' | 'approve'): [number, number, number] {
  switch (tone) {
    case 'block':
      return [0.76, 0.38, 0.36];
    case 'allow':
      return [0.42, 0.68, 0.58];
    case 'approve':
      return [0.56, 0.68, 0.82];
  }
}

function compileShader(gl: WebGLRenderingContext, type: number, source: string): WebGLShader | null {
  const shader = gl.createShader(type);
  if (!shader) return null;
  gl.shaderSource(shader, source);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

/**
 * Lightweight vanilla WebGL ambient boundary plane (~2KB, zero dependencies).
 * Falls back cleanly to static radial CSS illumination when WebGL is unavailable
 * or when prefers-reduced-motion is enabled.
 */
export function BoundaryFieldCanvas({ tone }: BoundaryFieldCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const targetTintRef = useRef<[number, number, number]>(tintForTone(tone));
  const prefersReduced = useReducedMotion();
  const [webglOk, setWebglOk] = useState(true);

  useEffect(() => {
    targetTintRef.current = tintForTone(tone);
  }, [tone]);

  useEffect(() => {
    if (prefersReduced) {
      return;
    }
    const canvas = canvasRef.current;
    if (!canvas) return;

    const gl =
      canvas.getContext('webgl', { alpha: false, antialias: false, depth: false, powerPreference: 'low-power' }) ??
      null;
    if (!gl) {
      setWebglOk(false);
      return;
    }

    const vert = compileShader(gl, gl.VERTEX_SHADER, VERT_SRC);
    const frag = compileShader(gl, gl.FRAGMENT_SHADER, FRAG_SRC);
    if (!vert || !frag) {
      setWebglOk(false);
      return;
    }

    const program = gl.createProgram();
    if (!program) {
      setWebglOk(false);
      return;
    }
    gl.attachShader(program, vert);
    gl.attachShader(program, frag);
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      gl.deleteProgram(program);
      setWebglOk(false);
      return;
    }

    const buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
      gl.STATIC_DRAW,
    );

    const posLoc = gl.getAttribLocation(program, 'a_pos');
    const resLoc = gl.getUniformLocation(program, 'u_res');
    const timeLoc = gl.getUniformLocation(program, 'u_time');
    const mouseLoc = gl.getUniformLocation(program, 'u_mouse');
    const tintLoc = gl.getUniformLocation(program, 'u_tint');

    const activateProgram = gl.useProgram.bind(gl);
    activateProgram(program);
    gl.enableVertexAttribArray(posLoc);
    gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

    const mouse = { x: 0.72, y: 0.48, tx: 0.72, ty: 0.48 };
    const currentTint: [number, number, number] = [...targetTintRef.current];

    const resize = () => {
      const parent = canvas.parentElement;
      if (!parent) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      const w = Math.max(1, Math.floor(parent.clientWidth * dpr));
      const h = Math.max(1, Math.floor(parent.clientHeight * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
        gl.viewport(0, 0, w, h);
      }
    };

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      mouse.tx = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
      mouse.ty = Math.min(1, Math.max(0, 1 - (e.clientY - rect.top) / rect.height));
    };

    const ro = new ResizeObserver(resize);
    if (canvas.parentElement) ro.observe(canvas.parentElement);
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    resize();

    let rafId = 0;
    let visible = true;
    const start = performance.now();

    const io = new IntersectionObserver(
      (entries) => {
        visible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0 },
    );
    io.observe(canvas);

    const render = (now: number) => {
      rafId = window.requestAnimationFrame(render);
      if (!visible || document.hidden) return;

      mouse.x += (mouse.tx - mouse.x) * 0.04;
      mouse.y += (mouse.ty - mouse.y) * 0.04;

      const target = targetTintRef.current;
      currentTint[0] += (target[0] - currentTint[0]) * 0.05;
      currentTint[1] += (target[1] - currentTint[1]) * 0.05;
      currentTint[2] += (target[2] - currentTint[2]) * 0.05;

      gl.uniform2f(resLoc, canvas.width, canvas.height);
      gl.uniform1f(timeLoc, (now - start) * 0.001);
      gl.uniform2f(mouseLoc, mouse.x, mouse.y);
      gl.uniform3f(tintLoc, currentTint[0], currentTint[1], currentTint[2]);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    };

    rafId = window.requestAnimationFrame(render);

    return () => {
      window.cancelAnimationFrame(rafId);
      io.disconnect();
      ro.disconnect();
      window.removeEventListener('pointermove', onPointerMove);
      gl.deleteBuffer(buffer);
      gl.deleteProgram(program);
      gl.deleteShader(vert);
      gl.deleteShader(frag);
    };
  }, [prefersReduced]);

  return (
    <div className={styles.layer} aria-hidden="true">
      {!prefersReduced && webglOk ? (
        <canvas ref={canvasRef} className={styles.canvas} />
      ) : (
        <div className={styles.fallback} />
      )}
      <div className={styles.vignette} />
    </div>
  );
}
