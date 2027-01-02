import { useEffect, useRef } from 'react';
import { ArrowUpRight } from 'lucide-react';
import visualRibbon from '../../assets/visual-ribbon.jpg';
import { CONTRIBUTING_URL } from '../../data/documentation';
import { DOCS_URL, RELEASE_URL, REPO_URL } from '../../data/navigation';
import { gsap, SplitText, prefersReducedMotion } from '../../lib/gsapEngine';
import { CrosshairRow, KineticPill, RollingText, WatchmanMark } from '../ui';
import styles from './ClosingSection.module.css';

interface ClosingSectionProps {
  onOpenConsole?: () => void;
}

export function ClosingSection({ onOpenConsole }: ClosingSectionProps) {
  const sectionRef = useRef<HTMLElement>(null);
  const ribbonRef = useRef<HTMLImageElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const copyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const sectionEl = sectionRef.current;
    const ribbonEl = ribbonRef.current;
    const headingEl = headingRef.current;
    const copyEl = copyRef.current;
    if (!sectionEl || prefersReducedMotion()) return;

    let split: SplitText | undefined;

    const ctx = gsap.context(() => {
      if (ribbonEl) {
        gsap.fromTo(
          ribbonEl,
          { y: -42, scale: 1.08 },
          {
            y: 42,
            scale: 1.0,
            ease: 'none',
            scrollTrigger: {
              trigger: sectionEl,
              start: 'top bottom',
              end: 'bottom top',
              scrub: true,
            },
          },
        );
      }

      if (headingEl) {
        split = SplitText.create(headingEl, {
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
          rotate: 4.5,
          transformOrigin: '0% 100%',
          opacity: 0,
          duration: 0.88,
          stagger: 0.055,
          ease: 'power4.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: headingEl,
            start: 'top 94%',
            once: true,
          },
        });
      }

      if (copyEl) {
        gsap.from(copyEl.children, {
          y: 18,
          opacity: 0,
          duration: 0.72,
          stagger: 0.08,
          delay: 0.14,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: copyEl,
            start: 'top 95%',
            once: true,
          },
        });
      }
    }, sectionEl);

    return () => {
      split?.revert();
      ctx.revert();
    };
  }, []);

  return (
    <section
      ref={sectionRef}
      id="closing"
      aria-labelledby="closing-heading"
      className={styles.section}
    >
      <div className={styles.backdrop} aria-hidden="true">
        <img
          ref={ribbonRef}
          src={visualRibbon}
          alt=""
          className={styles.ribbonImage}
          loading="lazy"
          decoding="async"
        />
        <div className={styles.scrim} />
      </div>

      <div className={`container ${styles.crossFrame}`}>
        <CrosshairRow count={5} />
      </div>

      <div className={`container ${styles.inner}`}>
        <div className={styles.markWrap} aria-hidden="true">
          <WatchmanMark size={28} />
        </div>

        <h2 ref={headingRef} id="closing-heading" className={styles.headline}>
          <span className={styles.linePrimary}>Build agents.</span>
          <span className={styles.lineMuted}>Keep boundaries.</span>
        </h2>

        <div ref={copyRef} className={styles.copyCluster}>
          <p className={styles.lead}>
            WatchmanAI v0.2.0 is pure Apache-2.0 with zero enterprise paywall. Install the binary, inspect every egress path and cryptographic proof offline, or contribute on GitHub.
          </p>

          <div className={styles.actions}>
            <KineticPill
              href={RELEASE_URL}
              target="_blank"
              rel="noopener noreferrer"
              label="Download v0.2.0"
              tone="light"
            />
            <KineticPill
              href={REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              label="View source"
              tone="dark"
            />
            <a href={DOCS_URL} target="_blank" rel="noopener noreferrer" className={styles.contributeLink}>
              <RollingText text="Browse docs" />
              <ArrowUpRight size={13} strokeWidth={1.6} aria-hidden="true" />
            </a>
            {onOpenConsole && (
              <button
                type="button"
                className={styles.pillQuiet}
                onClick={onOpenConsole}
              >
                <RollingText text="Open Console" />
              </button>
            )}
          </div>

          <a
            href={CONTRIBUTING_URL}
            className={styles.contributeLink}
            target="_blank"
            rel="noopener noreferrer"
          >
            <RollingText text="Contribute on GitHub" />
            <ArrowUpRight size={13} strokeWidth={1.6} aria-hidden="true" />
          </a>
        </div>
      </div>

      <div className={`container ${styles.crossFrame}`}>
        <CrosshairRow label="Continue to footer" count={4} />
      </div>
    </section>
  );
}
