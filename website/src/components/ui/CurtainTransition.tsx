import { useEffect, useRef } from 'react';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { WatchmanMark } from './WatchmanMark';
import styles from './CurtainTransition.module.css';

interface CurtainTransitionProps {
  /** Monotonically incremented whenever switching surfaces (Website <-> Console). */
  transitionKey: string;
  label?: string | undefined;
}

/**
 * Barba.js-inspired React-safe route transition veil choreographed with GSAP.
 * Sweeps a smoked-obsidian curtain up across the viewport with the Watchman mark and hairline bar
 * without fighting React 19 virtual DOM reconciliation.
 */
export function CurtainTransition({ transitionKey, label }: CurtainTransitionProps) {
  const veilRef = useRef<HTMLDivElement>(null);
  const barRef = useRef<HTMLDivElement>(null);
  const brandRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (transitionKey === 'init') return;
    const veil = veilRef.current;
    const bar = barRef.current;
    const brand = brandRef.current;
    if (!veil || !bar || !brand || prefersReducedMotion()) return;

    const tl = gsap.timeline({
      defaults: { ease: 'power4.inOut' },
    });

    tl.set(veil, { display: 'flex', yPercent: 100 })
      .set(brand, { opacity: 0, y: 12 })
      .set(bar, { scaleX: 0 })
      .to(veil, { yPercent: 0, duration: 0.34 })
      .to(brand, { opacity: 1, y: 0, duration: 0.22, ease: 'power3.out' }, '-=0.14')
      .to(bar, { scaleX: 1, duration: 0.26, ease: 'power2.out' }, '<')
      .to(brand, { opacity: 0, y: -10, duration: 0.16, ease: 'power2.in' }, '+=0.05')
      .to(veil, { yPercent: -100, duration: 0.38 }, '-=0.08')
      .set(veil, { display: 'none' });

    return () => {
      tl.kill();
    };
  }, [transitionKey]);

  return (
    <div ref={veilRef} className={styles.veil} aria-hidden="true">
      <div ref={brandRef} className={styles.center}>
        <WatchmanMark size={26} />
        {label && <span className={styles.label}>{label}</span>}
        <div className={styles.track}>
          <div ref={barRef} className={styles.bar} />
        </div>
      </div>
    </div>
  );
}
