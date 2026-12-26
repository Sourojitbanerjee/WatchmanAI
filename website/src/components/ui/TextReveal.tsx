import { useEffect, useRef } from 'react';
import { gsap, SplitText, prefersReducedMotion } from '../../lib/gsapEngine';

interface TextRevealProps {
  text: string;
  as?: 'h1' | 'h2' | 'h3';
  id?: string | undefined;
  className?: string | undefined;
  /** Immediate mount reveal for hero; ScrollTrigger reveal below the fold. */
  immediate?: boolean | undefined;
  /** Optional slight base delay in seconds. */
  delay?: number | undefined;
  /** Optional second muted phrase ("Primary. Muted."). */
  mutedSuffix?: string | undefined;
}

/**
 * Watchman × Lusion kinetic typography reveal:
 * Descender-safe clip masks paired with Lusion's signature baseline un-rotate
 * (`yPercent: 112` + `rotate: 3.5deg` settling on `power4.out`) — keeps the
 * final heading pinned cleanly in document flow so descenders never collide with lead copy.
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

      split.masks.forEach((maskNode) => {
        if (maskNode instanceof HTMLElement) {
          maskNode.style.paddingBottom = '0.16em';
          maskNode.style.marginBottom = '-0.16em';
        }
      });

      gsap.from(split.words, {
        yPercent: 112,
        rotate: immediate ? 4.5 : 3,
        transformOrigin: '0% 100%',
        opacity: 0,
        duration: immediate ? 0.88 : 0.72,
        stagger: immediate ? 0.045 : 0.032,
        delay,
        ease: 'power4.out',
        clearProps: 'transform,opacity',
        ...(immediate
          ? {}
          : {
              scrollTrigger: {
                trigger: el,
                start: 'top 95%',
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
