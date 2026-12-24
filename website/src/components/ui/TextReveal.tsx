import { Fragment } from 'react';
import { m, useReducedMotion } from 'motion/react';
import { DURATION, EASE_OUT, VIEWPORT_ONCE } from '../../lib/motion';

interface TextRevealProps {
  text: string;
  as?: 'h1' | 'h2' | 'h3';
  id?: string | undefined;
  className?: string | undefined;
  /** Immediate mount reveal for the hero; viewport reveal below the fold. */
  immediate?: boolean | undefined;
  /** Slight base delay in seconds for staged editorial entrances. */
  delay?: number | undefined;
}

/**
 * Calm word-staged editorial headline reveal (transform/opacity only).
 * Keeps the complete string accessible via the heading's text content (no layout shift,
 * instant end state under prefers-reduced-motion).
 */
export function TextReveal({
  text,
  as = 'h2',
  id,
  className,
  immediate = false,
  delay = 0,
}: TextRevealProps) {
  const prefersReduced = useReducedMotion();
  const Tag = as;

  if (prefersReduced) {
    return (
      <Tag id={id} className={className}>
        {text}
      </Tag>
    );
  }

  const words = text.split(' ');
  const step = Math.min(0.036, 0.28 / Math.max(words.length, 1));

  return (
    <Tag id={id} className={className} aria-label={text}>
      {words.map((word, idx) => (
        <Fragment key={`${word}-${idx}`}>
          <m.span
            aria-hidden="true"
            style={{ display: 'inline-block' }}
            initial={{ opacity: immediate ? 0.88 : 0.4, y: immediate ? 14 : 10 }}
            {...(immediate
              ? { animate: { opacity: 1, y: 0 } }
              : { whileInView: { opacity: 1, y: 0 }, viewport: VIEWPORT_ONCE })}
            transition={{
              duration: immediate ? DURATION.hero : DURATION.long,
              ease: EASE_OUT,
              delay: delay + idx * step,
            }}
          >
            {word}
          </m.span>
          {idx < words.length - 1 ? ' ' : ''}
        </Fragment>
      ))}
    </Tag>
  );
}
