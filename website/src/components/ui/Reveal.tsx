import type { ReactNode } from 'react';
import { m, useReducedMotion } from 'motion/react';
import { DURATION, EASE_OUT, STAGGER, VIEWPORT_ONCE } from '../../lib/motion';

interface RevealProps {
  children: ReactNode;
  delayIndex?: number | undefined;
  offsetY?: number | undefined;
  immediate?: boolean | undefined;
  className?: string | undefined;
}

/**
 * Transform/opacity-only reveal built on Motion for React (LazyMotion compatible).
 * Uses `amount: 'some'` so tall blocks on narrow viewports never stay hidden,
 * and collapses straight to its end state when reduced motion is requested.
 */
export function Reveal({
  children,
  delayIndex = 0,
  offsetY = 12,
  immediate = false,
  className,
}: RevealProps) {
  const prefersReduced = useReducedMotion();

  if (prefersReduced) {
    return <div className={className}>{children}</div>;
  }

  const transition = {
    duration: immediate ? DURATION.hero : DURATION.long,
    ease: EASE_OUT,
    delay: Math.min(delayIndex, 5) * STAGGER.step,
  };

  if (immediate) {
    return (
      <m.div
        className={className}
        initial={{ opacity: 0.92, y: offsetY }}
        animate={{ opacity: 1, y: 0 }}
        transition={transition}
      >
        {children}
      </m.div>
    );
  }

  return (
    <m.div
      className={className}
      initial={{ opacity: 0.35, y: offsetY }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={VIEWPORT_ONCE}
      transition={transition}
    >
      {children}
    </m.div>
  );
}
