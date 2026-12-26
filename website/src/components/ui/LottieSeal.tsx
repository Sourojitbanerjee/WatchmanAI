import { useEffect, useRef } from 'react';
import lottie from 'lottie-web/build/player/lottie_light';
import { buildWatchmanSealData } from '../../data/lottieSeals';
import { prefersReducedMotion } from '../../lib/gsapEngine';

interface LottieSealProps {
  tone: 'block' | 'allow' | 'approve';
  size?: number | undefined;
  className?: string | undefined;
}

/**
 * Vector Lottie animation (SVG renderer) for Watchman's `[ | ]` verdict seals.
 * Crisp at every Retina DPR, replays cleanly when verdict tone switches, and rests on final frame
 * when prefers-reduced-motion is active.
 */
export function LottieSeal({ tone, size = 22, className }: LottieSealProps) {
  const hostRef = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    const anim = lottie.loadAnimation({
      container: host,
      renderer: 'svg',
      loop: tone === 'approve' && !prefersReducedMotion(),
      autoplay: !prefersReducedMotion(),
      animationData: buildWatchmanSealData(tone),
    });

    if (prefersReducedMotion()) {
      anim.goToAndStop(32, true);
    }

    return () => {
      anim.destroy();
    };
  }, [tone]);

  return (
    <span
      ref={hostRef}
      aria-hidden="true"
      className={className}
      style={{
        display: 'inline-flex',
        width: size,
        height: size,
        flexShrink: 0,
      }}
    />
  );
}
