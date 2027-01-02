import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { SplitText } from 'gsap/SplitText';
import { DrawSVGPlugin } from 'gsap/DrawSVGPlugin';
import { ScrambleTextPlugin } from 'gsap/ScrambleTextPlugin';
import Lenis from 'lenis';

gsap.registerPlugin(ScrollTrigger, SplitText, DrawSVGPlugin, ScrambleTextPlugin);

export { gsap, ScrollTrigger, SplitText, DrawSVGPlugin, ScrambleTextPlugin };

let activeLenis: Lenis | null = null;
let scrollLockCount = 0;

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined') return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/**
 * Mounts Lenis smooth inertia scroll synchronized directly to GSAP's ticker
 * so ScrollTrigger scrubs and pinned timelines stay 1:1 locked with zero jitter.
 * Elements bearing `data-lenis-prevent` scroll independently without leaking wheel events.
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
    prevent: (node) =>
      node instanceof HTMLElement &&
      Boolean(node.closest('[data-lenis-prevent], [role="dialog"], dialog[open]')),
  });

  lenis.on('scroll', (e: { progress: number }) => {
    if (ScrollTrigger.getAll().length > 0) {
      ScrollTrigger.update();
    }
    onProgress?.(e.progress);
  });

  const tick = (time: number) => {
    lenis.raf(time * 1000);
  };

  gsap.ticker.add(tick);
  activeLenis = lenis;

  // Keep ScrollTrigger offsets accurate after web fonts load and dynamic heights change
  let refreshRaf = 0;
  const scheduleRefresh = () => {
    if (refreshRaf) window.cancelAnimationFrame(refreshRaf);
    refreshRaf = window.requestAnimationFrame(() => {
      refreshRaf = 0;
      ScrollTrigger.refresh();
    });
  };

  let lastScrollHeight = document.documentElement.scrollHeight;
  const ro = new ResizeObserver(() => {
    const nextH = document.documentElement.scrollHeight;
    if (Math.abs(nextH - lastScrollHeight) > 4) {
      lastScrollHeight = nextH;
      scheduleRefresh();
    }
  });
  const mainEl = document.getElementById('main-content');
  if (mainEl) ro.observe(mainEl);

  let disposed = false;
  if ('fonts' in document) {
    void document.fonts.ready.then(() => {
      if (!disposed) scheduleRefresh();
    });
  }
  window.addEventListener('load', scheduleRefresh, { once: true });

  return () => {
    disposed = true;
    if (refreshRaf) window.cancelAnimationFrame(refreshRaf);
    ro.disconnect();
    window.removeEventListener('load', scheduleRefresh);
    gsap.ticker.remove(tick);
    lenis.destroy();
    if (activeLenis === lenis) {
      activeLenis = null;
    }
  };
}

/**
 * Reference-counted scroll lock for modals, drawers, and Command Palette.
 * Halts both Lenis inertia scroll and native body scrolling so inner lists never leak.
 */
export function lockPageScroll(): () => void {
  if (typeof document === 'undefined') return () => {};
  scrollLockCount += 1;
  if (scrollLockCount === 1) {
    const scrollbarW = window.innerWidth - document.documentElement.clientWidth;
    document.documentElement.style.overflow = 'hidden';
    document.body.style.overflow = 'hidden';
    if (scrollbarW > 0) {
      document.body.style.paddingRight = `${scrollbarW}px`;
    }
    activeLenis?.stop();
  }

  let released = false;
  return () => {
    if (released) return;
    released = true;
    scrollLockCount = Math.max(0, scrollLockCount - 1);
    if (scrollLockCount === 0) {
      document.documentElement.style.overflow = '';
      document.body.style.overflow = '';
      document.body.style.paddingRight = '';
      activeLenis?.start();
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
    activeLenis.scrollTo(target, { offset: -64, duration: 0.92 });
  } else {
    target.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
  }
}
