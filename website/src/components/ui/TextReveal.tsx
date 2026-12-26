import { useEffect, useRef } from 'react';
import { gsap, SplitText, prefersReducedMotion } from '../../lib/gsapEngine';

interface TextRevealProps {
  text: string;
  as?: 'h1' | 'h2' | 'h3';
  id?: string | undefined;
  className?: string | undefined;
  /** Immediate mount reveal for hero; ScrollTrigger scrub/reveal below the fold. */
  immediate?: boolean | undefined;
  /** Optional slight base delay in seconds. */
  delay?: number | undefined;
  /** Optional second muted phrase appended Apple-keynote style ("Primary. Muted."). */
  mutedSuffix?: string | undefined;
}

/**
 * GSAP SplitText kinetic typography reveal matching Apple/Framer polish:
 * clean line-masked upward word glide using transform + opacity only,
 * reverting cleanly on unmount and honoring prefers-reduced-motion.
 */
export function TextReveal({
  text,
  as = 'h2',
  id,
  className,
  immediate = false,
  delay = 0,
  mutedSuffix,
}: TextRevealProps) {
  const elRef = useRef<HTMLHeadingElement>(null);
  const Tag = as;

  useEffect(() => {
    const el = elRef.current;
    if (!el || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      const split = SplitText.create(el, {
        type: 'words',
        mask: 'words',
      });

      gsap.from(split.words, {
        yPercent: 108,
        opacity: 0,
        duration: immediate ? 0.85 : 0.72,
        stagger: immediate ? 0.045 : 0.032,
        delay,
        ease: 'power4.out',
        clearProps: 'transform,opacity',
        ...(immediate
          ? {}
          : {
              scrollTrigger: {
                trigger: el,
                start: 'top 88%',
                once: true,
              },
            }),
      });

      return () => split.revert();
    }, el);

    return () => ctx.revert();
  }, [delay, immediate]);

  return (
    <Tag ref={elRef} id={id} className={className}>
      {text}
      {mutedSuffix && (
        <>
          {' '}
          <span style={{ color: 'var(--color-muted)' }}>{mutedSuffix}</span>
        </>
      )}
    </Tag>
  );
}
