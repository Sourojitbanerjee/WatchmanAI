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
  /** Enable Lusion-inspired subtle scroll-linked vertical parallax shift on heading. */
  parallax?: boolean | undefined;
}

/**
 * Watchman × Lusion kinetic typography reveal:
 * Descender-safe clip masks paired with Lusion's signature baseline un-rotate
 * (`yPercent: 112` + `rotate: 3.5deg` settling on `power4.out`), weight 400 discipline,
 * and optional gentle vertical scroll parallax.
 */
export function TextReveal({
  text,
  as = 'h2',
  id,
  className,
  immediate = false,
  delay = 0,
  mutedSuffix,
  parallax = false,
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
          maskNode.style.paddingBottom = '0.14em';
          maskNode.style.marginBottom = '-0.14em';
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
                start: 'top 90%',
                once: true,
              },
            }),
      });

      if (parallax && !immediate) {
        gsap.fromTo(
          el,
          { y: 18 },
          {
            y: -18,
            ease: 'none',
            scrollTrigger: {
              trigger: el,
              start: 'top bottom',
              end: 'bottom top',
              scrub: 0.6,
            },
          },
        );
      }

      return () => split.revert();
    }, el);

    return () => ctx.revert();
  }, [delay, immediate, parallax]);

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
