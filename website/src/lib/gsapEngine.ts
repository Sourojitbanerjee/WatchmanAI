import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { SplitText } from 'gsap/SplitText';
import { DrawSVGPlugin } from 'gsap/DrawSVGPlugin';
import { ScrambleTextPlugin } from 'gsap/ScrambleTextPlugin';
import Lenis from 'lenis';

gsap.registerPlugin(ScrollTrigger, SplitText, DrawSVGPlugin, ScrambleTextPlugin);

export { gsap, ScrollTrigger, SplitText, DrawSVGPlugin, ScrambleTextPlugin };

let activeLenis: Lenis | null = null;

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined') return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/**
 * Mounts Lenis smooth inertia scroll synchronized directly to GSAP's ticker
 * so ScrollTrigger scrubs and pinned timelines stay 1:1 locked with zero jitter.
 */
export function initSmoothScroll(onProgress?: (progress: number) => void): () => void {
  if (prefersReducedMotion()) {
    const onNative = () => {
      const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      onProgress?.(Math.min(1, Math.max(0, window.scrollY / max)));
    };
    window.addEventListener('scroll', onNative, { passive: true });
    onNative();
    return () => window.removeEventListener('scroll', onNative);
  }

  const lenis = new Lenis({
    duration: 1.05,
    easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
    smoothWheel: true,
    touchMultiplier: 1.35,
  });

  lenis.on('scroll', (e: { progress: number }) => {
    ScrollTrigger.update();
    onProgress?.(e.progress);
  });

  const tick = (time: number) => {
    lenis.raf(time * 1000);
  };

  gsap.ticker.add(tick);
  gsap.ticker.lagSmoothing(0);
  activeLenis = lenis;

  return () => {
    gsap.ticker.remove(tick);
    lenis.destroy();
    if (activeLenis === lenis) {
      activeLenis = null;
    }
  };
}

export function smoothScrollToAnchor(id: string): void {
  const target = document.getElementById(id);
  if (!target) {
    if (activeLenis) activeLenis.scrollTo(0);
    else window.scrollTo({ top: 0 });
    return;
  }
  if (activeLenis && !prefersReducedMotion()) {
    activeLenis.scrollTo(target, { offset: -64, duration: 0.95 });
  } else {
    target.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
  }
}
