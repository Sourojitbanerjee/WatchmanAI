import { useEffect, useRef } from 'react';
import { ArrowUpRight } from 'lucide-react';
import visualRibbon from '../../assets/visual-ribbon.jpg';
import { CONTRIBUTING_URL } from '../../data/documentation';
import { DOCS_URL, REPO_URL } from '../../data/navigation';
import { gsap, SplitText, prefersReducedMotion } from '../../lib/gsapEngine';
import { WatchmanMark } from '../ui';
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
          { y: -40, scale: 1.06 },
          {
            y: 40,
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

        gsap.from(split.words, {
          yPercent: 108,
          opacity: 0,
          duration: 0.82,
          stagger: 0.055,
          ease: 'power4.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: headingEl,
            start: 'top 86%',
            once: true,
          },
        });
      }

      if (copyEl) {
        gsap.from(copyEl.children, {
          y: 16,
          opacity: 0,
          duration: 0.68,
          stagger: 0.08,
          delay: 0.14,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: copyEl,
            start: 'top 90%',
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

      <div className={`container ${styles.inner}`}>
        <div className={styles.markWrap} aria-hidden="true">
          <WatchmanMark size={26} />
        </div>

        <h2 ref={headingRef} id="closing-heading" className={styles.headline}>
          <span className={styles.linePrimary}>Build agents.</span>
          <span className={styles.lineMuted}>Keep boundaries.</span>
        </h2>

        <div ref={copyRef} className={styles.copyCluster}>
          <p className={styles.lead}>
            Watchman is open source under Apache-2.0. Read the Go implementation, inspect where the boundary stops, or help sharpen the first release.
          </p>

          <div className={styles.actions}>
            <a
              href={REPO_URL}
              className={styles.pillPrimary}
              target="_blank"
              rel="noopener noreferrer"
            >
              View on GitHub
            </a>
            <a
              href={DOCS_URL}
              className={styles.pillSecondary}
              target="_blank"
              rel="noopener noreferrer"
            >
              Browse docs
            </a>
            {onOpenConsole && (
              <button
                type="button"
                className={styles.pillQuiet}
                onClick={onOpenConsole}
              >
                Open Console UI
              </button>
            )}
          </div>

          <a
            href={CONTRIBUTING_URL}
            className={styles.contributeLink}
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>Contribute on GitHub</span>
            <ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" />
          </a>
        </div>
      </div>
    </section>
  );
}
