import { useEffect, useRef, useState } from 'react';
import { ARCHITECTURE_STAGES, ENFORCEMENT_PRECEDENCE } from '../../data/architecture';
import type { ArchitectureStage, ArchitectureStageId } from '../../data/architecture';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { SectionShell } from '../ui';
import { ArchitectureDiagram } from './ArchitectureDiagram';
import styles from './ArchitectureSection.module.css';

const DEFAULT_STAGE = ARCHITECTURE_STAGES[2] as ArchitectureStage;

export function ArchitectureSection() {
  const [activeStageId, setActiveStageId] = useState<ArchitectureStageId>(DEFAULT_STAGE.id);
  const [mode, setMode] = useState<'mediated' | 'bypass'>('mediated');
  const detailRef = useRef<HTMLDivElement | null>(null);
  const ladderRef = useRef<HTMLDivElement | null>(null);

  const activeStage =
    ARCHITECTURE_STAGES.find((stage) => stage.id === activeStageId) ?? DEFAULT_STAGE;

  // Smooth stage detail swap via GSAP on mount/remount (keyed by activeStage.id)
  useEffect(() => {
    const el = detailRef.current;
    if (!el || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        el,
        { opacity: 0.25, y: 6 },
        { opacity: 1, y: 0, duration: 0.28, ease: 'power3.out', clearProps: 'transform' },
      );
    }, el);

    return () => ctx.revert();
  }, []);

  // Subtle ScrollTrigger reveal for bottom hairline columns
  useEffect(() => {
    const el = ladderRef.current;
    if (!el || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        el,
        { opacity: 0, y: 18 },
        {
          opacity: 1,
          y: 0,
          duration: 0.65,
          ease: 'power3.out',
          clearProps: 'transform',
          scrollTrigger: {
            trigger: el,
            start: 'top 86%',
            once: true,
          },
        },
      );
    }, el);

    return () => ctx.revert();
  }, []);

  return (
    <SectionShell
      id="architecture"
      headingId="architecture-heading"
      eyebrow="System architecture"
      title="One boundary,"
      mutedTitle="from request to record."
      lead="Six clear steps stand between an AI agent and the resources it calls. Watchman separates checking a request, deciding what to do, and recording the result."
      surface="paper"
      ruleTop
      showSeam
    >
      <div className={styles.toolbar}>
        <fieldset className={styles.modeTabs}>
          <legend className="sr-only">Boundary view mode</legend>
          <button
            type="button"
            className={cn(styles.modeTab, mode === 'mediated' && styles.modeTabActive)}
            aria-pressed={mode === 'mediated'}
            onClick={() => setMode('mediated')}
          >
            <span>Routed through Watchman</span>
            {mode === 'mediated' && <span className={styles.modeUnderline} aria-hidden="true" />}
          </button>
          <button
            type="button"
            className={cn(styles.modeTab, mode === 'bypass' && styles.modeTabActive)}
            aria-pressed={mode === 'bypass'}
            onClick={() => setMode('bypass')}
          >
            <span>Outside the boundary</span>
            {mode === 'bypass' && <span className={styles.modeUnderline} aria-hidden="true" />}
          </button>
        </fieldset>
        <span className={styles.scopeHint}>
          Coverage applies only to supported paths routed through Watchman.
        </span>
      </div>

      <ArchitectureDiagram
        activeStageId={activeStageId}
        showBypass={mode === 'bypass'}
        onSelectStage={(id) => {
          setActiveStageId(id);
          if (mode === 'bypass' && id !== 'agent') {
            setMode('mediated');
          }
        }}
      />

      {/* De-boxed Framer hairline 2-column detail & precedence grid */}
      <div ref={ladderRef} className={styles.detailGrid}>
        <div className={styles.stageDetail}>
          <div key={activeStage.id} ref={detailRef} className={styles.stageDetailInner}>
            <div className={styles.stageMetaRow}>
              <span className={styles.stageNum}>{activeStage.index}</span>
              <h3 className={styles.stageTitle}>{activeStage.label}</h3>
            </div>
            <p className={styles.stageSummary}>{activeStage.summary}</p>

            <div className={styles.metaBlock}>
              <span className={styles.metaLabel}>Implemented in</span>
              <ul className={styles.packageList}>
                {activeStage.packages.map((pkg) => (
                  <li key={pkg}>
                    <code className={styles.packageCode}>{pkg}</code>
                  </li>
                ))}
              </ul>
            </div>

            <p className={styles.boundaryNote}>{activeStage.boundaryNote}</p>
          </div>

          <dl className={styles.guaranteeList}>
            <div className={styles.guaranteeRow}>
              <dt className={styles.guaranteeKey}>Phase 16 isolation</dt>
              <dd className={styles.guaranteeVal}>
                <code>sandbox.network_mode: deny</code>
                <span className={styles.guaranteeSub}>
                  macOS Seatbelt / Linux CLONE_NEWNET (fail-closed elsewhere; default inherit permits direct sockets)
                </span>
              </dd>
            </div>
            <div className={styles.guaranteeRow}>
              <dt className={styles.guaranteeKey}>Phase 23 evidence</dt>
              <dd className={styles.guaranteeVal}>
                <code>Receipt v2 · flock / LockFileEx</code>
                <span className={styles.guaranteeSub}>
                  Lifetime-exclusive writer lock; recorder.lease is diagnostic only; legacy v1 remains verifiable
                </span>
              </dd>
            </div>
          </dl>
        </div>

        <aside className={styles.priorityCol} aria-labelledby="priority-heading">
          <div className={styles.priorityHeader}>
            <h3 id="priority-heading" className={styles.priorityHead}>
              Which rule takes priority
            </h3>
            <p className={styles.prioritySub}>
              When several rules match at once, Watchman always applies the strictest outcome first.
            </p>
          </div>
          <ol className={styles.priorityList}>
            {ENFORCEMENT_PRECEDENCE.map((item) => {
              const barClass =
                item.rank <= 3
                  ? styles.priorityRowStop
                  : item.rank === 4
                    ? styles.priorityRowGate
                    : styles.priorityRowPass;
              return (
                <li key={item.verdict} className={cn(styles.priorityRow, barClass)}>
                  <span className={styles.rank}>{item.rank}</span>
                  <div className={styles.priorityBody}>
                    <span className={styles.priorityTitle}>{item.title}</span>
                    <p className={styles.priorityMeaning}>{item.meaning}</p>
                  </div>
                  <code className={styles.priorityCode}>{item.verdict}</code>
                </li>
              );
            })}
          </ol>
        </aside>
      </div>
    </SectionShell>
  );
}
