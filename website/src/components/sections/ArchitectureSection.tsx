import { useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { ARCHITECTURE_STAGES, ENFORCEMENT_PRECEDENCE } from '../../data/architecture';
import type { ArchitectureStage, ArchitectureStageId } from '../../data/architecture';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { Reveal, SectionShell } from '../ui';
import { ArchitectureDiagram } from './ArchitectureDiagram';
import styles from './ArchitectureSection.module.css';

const DEFAULT_STAGE = ARCHITECTURE_STAGES[2] as ArchitectureStage;

export function ArchitectureSection() {
  const [activeStageId, setActiveStageId] = useState<ArchitectureStageId>(DEFAULT_STAGE.id);
  const [mode, setMode] = useState<'mediated' | 'bypass'>('mediated');
  const prefersReduced = useReducedMotion();

  const activeStage =
    ARCHITECTURE_STAGES.find((stage) => stage.id === activeStageId) ?? DEFAULT_STAGE;

  return (
    <SectionShell
      id="architecture"
      headingId="architecture-heading"
      title="One boundary, from request to record."
      lead="Six clear steps stand between an AI agent and the resources it calls. Watchman separates checking a request, deciding what to do, and recording the result."
      surface="paper-2"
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
            {mode === 'mediated' && (
              <m.span
                layoutId="arch-mode-line"
                className={styles.modeUnderline}
                transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
              />
            )}
          </button>
          <button
            type="button"
            className={cn(styles.modeTab, mode === 'bypass' && styles.modeTabActive)}
            aria-pressed={mode === 'bypass'}
            onClick={() => setMode('bypass')}
          >
            <span>Outside the boundary</span>
            {mode === 'bypass' && (
              <m.span
                layoutId="arch-mode-line"
                className={styles.modeUnderline}
                transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
              />
            )}
          </button>
        </fieldset>
        <span className={styles.scopeHint}>
          Coverage applies only to supported paths routed through Watchman.
        </span>
      </div>

      <Reveal>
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
      </Reveal>

      <div className={`grid-12 ${styles.detailGrid}`}>
        <div className={styles.stageDetail}>
          <AnimatePresence mode="wait" initial={false}>
            <m.div
              key={activeStage.id}
              initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
              transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
            >
              <div className={styles.stageMetaRow}>
                <span className={styles.stageNum}>{activeStage.index}</span>
                <h3 className={styles.stageTitle}>{activeStage.label}</h3>
              </div>
              <p className={styles.stageSummary}>{activeStage.summary}</p>
              <div className={styles.detailMeta}>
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
            </m.div>
          </AnimatePresence>
        </div>

        <aside className={styles.priorityCol} aria-labelledby="priority-heading">
          <div>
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
