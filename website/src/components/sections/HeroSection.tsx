import { useEffect, useRef, useState } from 'react';
import visualBoundary from '../../assets/visual-boundary.jpg';
import { REPO_URL } from '../../data/navigation';
import type { HeroPreviewCase } from '../../data/heroPreview';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { cn } from '../../lib/cn';
import {
  CrosshairRow,
  KineticPill,
  RollingText,
  ScrambleLabel,
  TextReveal,
  ThreeBoundaryScene,
} from '../ui';
import { HeroBoundaryPreview } from './HeroBoundaryPreview';
import styles from './HeroSection.module.css';

const HERO_SPECS = ['Go 1.26', 'Receipt v2', 'Apache-2.0', 'Pre-release'] as const;

export function HeroSection() {
  const sectionRef = useRef<HTMLElement>(null);
  const visualParallaxRef = useRef<HTMLDivElement>(null);
  const visualImageRef = useRef<HTMLImageElement>(null);
  const ambientGlowRef = useRef<HTMLDivElement>(null);
  const copyGroupRef = useRef<HTMLDivElement>(null);
  const previewColumnRef = useRef<HTMLDivElement>(null);
  const [activeTone, setActiveTone] = useState<HeroPreviewCase['id']>('block');

  useEffect(() => {
    const section = sectionRef.current;
    if (!section || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      const introItems = copyGroupRef.current?.querySelectorAll('[data-hero-intro]');
      if (introItems && introItems.length > 0) {
        gsap.from(introItems, {
          y: 16,
          opacity: 0,
          duration: 0.78,
          stagger: 0.065,
          delay: 0.06,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
        });
      }

      if (previewColumnRef.current) {
        gsap.from(previewColumnRef.current, {
          y: 24,
          opacity: 0,
          scale: 0.985,
          duration: 0.95,
          delay: 0.18,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
        });
      }

      if (visualImageRef.current) {
        gsap.from(visualImageRef.current, {
          opacity: 0,
          scale: 0.95,
          duration: 1.2,
          ease: 'power2.out',
          clearProps: 'transform,opacity',
        });
      }

      if (visualParallaxRef.current) {
        gsap.to(visualParallaxRef.current, {
          yPercent: 14,
          scale: 1.07,
          opacity: 0.16,
          ease: 'none',
          scrollTrigger: {
            trigger: section,
            start: 'top top',
            end: 'bottom top',
            scrub: 0.65,
          },
        });
      }

      if (ambientGlowRef.current) {
        gsap.to(ambientGlowRef.current, {
          yPercent: 18,
          opacity: 0.22,
          ease: 'none',
          scrollTrigger: {
            trigger: section,
            start: 'top top',
            end: 'bottom top',
            scrub: 0.8,
          },
        });
      }
    }, section);

    return () => ctx.revert();
  }, []);

  return (
    <section
      id="top"
      ref={sectionRef}
      aria-labelledby="hero-heading"
      className={styles.hero}
    >
      <ThreeBoundaryScene tone={activeTone} />

      <div
        ref={ambientGlowRef}
        className={cn(
          styles.ambientTone,
          activeTone === 'block' && styles.ambientBlock,
          activeTone === 'allow' && styles.ambientAllow,
          activeTone === 'approve' && styles.ambientApprove,
        )}
        aria-hidden="true"
      />

      <div className={styles.visualStage} aria-hidden="true">
        <div ref={visualParallaxRef} className={styles.visualParallax}>
          <img
            ref={visualImageRef}
            src={visualBoundary}
            alt=""
            className={styles.visualImage}
            loading="eager"
            decoding="async"
          />
        </div>
      </div>

      <div className={styles.vignette} aria-hidden="true" />

      <div className={`container grid-12 ${styles.inner}`}>
        <div ref={copyGroupRef} className={styles.copyColumn}>
          <div className={styles.eyebrow} data-hero-intro>
            <span className={styles.eyebrowRule} aria-hidden="true" />
            <ScrambleLabel text="OPEN-SOURCE · GO 1.26" className={styles.eyebrowText} />
          </div>

          <TextReveal
            as="h1"
            id="hero-heading"
            text="Security boundaries"
            mutedSuffix="for AI agents."
            className={styles.headline}
            immediate
          />

          <p className={styles.lead} data-hero-intro>
            Watchman mediates supported network, WebSocket, MCP, and A2A calls before dispatch—enforcing deterministic policy and recording verifiable receipts offline.
          </p>

          <div className={styles.actions} data-hero-intro>
            <KineticPill
              href={REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              label="View on GitHub"
              tone="light"
            />
            <KineticPill
              href="#demo"
              label="Walkthrough"
              tone="dark"
            />
            <a href="#/console" className={styles.ctaLink}>
              <RollingText text="Open Console" />
            </a>
          </div>

          <ul className={styles.specLine} aria-label="Repository specifications" data-hero-intro>
            {HERO_SPECS.map((spec, index) => (
              <li key={spec} className={styles.specItem}>
                {index > 0 && (
                  <span className={styles.specDot} aria-hidden="true">
                    ·
                  </span>
                )}
                <span>{spec}</span>
              </li>
            ))}
          </ul>
        </div>

        <div ref={previewColumnRef} className={styles.visualColumn}>
          <HeroBoundaryPreview onToneChange={setActiveTone} />
        </div>
      </div>

      <div className={`container ${styles.heroFloor}`}>
        <CrosshairRow label="Scroll to explore" count={4} />
      </div>
    </section>
  );
}
