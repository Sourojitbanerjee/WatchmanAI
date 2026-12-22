import { useRef } from 'react';
import { m, useReducedMotion, useScroll, useTransform } from 'motion/react';
import { DOCS_URL, REPO_URL } from '../../data/navigation';
import { Button, Reveal } from '../ui';
import { HeroBoundaryPreview } from './HeroBoundaryPreview';
import styles from './HeroSection.module.css';

export function HeroSection() {
  const sectionRef = useRef<HTMLElement>(null);
  const prefersReduced = useReducedMotion();

  /* Single restrained scroll-linked depth plane on background hairline rules only. */
  const { scrollYProgress } = useScroll({
    target: sectionRef,
    offset: ['start start', 'end start'],
  });
  const gridY = useTransform(scrollYProgress, [0, 1], prefersReduced ? [0, 0] : [0, 20]);

  return (
    <section
      id="top"
      ref={sectionRef}
      aria-labelledby="hero-heading"
      className={styles.hero}
    >
      <m.div
        className={`bench-grid-bg ${styles.backdropLayer}`}
        style={{ y: gridY }}
        aria-hidden="true"
      />

      <div className={`container grid-12 ${styles.inner}`}>
        <div className={styles.copyColumn}>
          <Reveal immediate offsetY={12}>
            <h1 id="hero-heading" className={styles.headline}>
              Your AI agents need a security boundary.
            </h1>
          </Reveal>

          <Reveal immediate delayIndex={1} offsetY={10}>
            <p className={styles.lead}>
              Watchman inspects agent activity, evaluates policy, and contains unsafe mediated actions.
            </p>
          </Reveal>

          <Reveal immediate delayIndex={2} offsetY={8}>
            <div className={styles.actions}>
              <Button
                href={REPO_URL}
                variant="primary"
                target="_blank"
                rel="noopener noreferrer"
              >
                View on GitHub
              </Button>
              <Button
                href={DOCS_URL}
                variant="secondary"
                target="_blank"
                rel="noopener noreferrer"
              >
                Read the docs
              </Button>
            </div>
          </Reveal>

          <Reveal immediate delayIndex={3} offsetY={6}>
            <ul className={styles.factRow} aria-label="Project overview">
              <li className={styles.factItem}>Built in Go</li>
              <li className={styles.factItem}>Apache-2.0</li>
              <li className={styles.factItem}>Pre-release source</li>
            </ul>
          </Reveal>
        </div>

        <Reveal immediate delayIndex={2} offsetY={14} className={styles.visualColumn}>
          <HeroBoundaryPreview />
        </Reveal>
      </div>
    </section>
  );
}
