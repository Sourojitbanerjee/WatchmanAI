import { useRef, useState } from 'react';
import type { KeyboardEvent } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { HERO_PIPELINE_STAGES, HERO_PREVIEW_CASES } from '../../data/heroPreview';
import type { HeroPreviewCase } from '../../data/heroPreview';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { GlassSurface, VerdictBadge } from '../ui';
import styles from './HeroBoundaryPreview.module.css';

const DEFAULT_CASE = HERO_PREVIEW_CASES[0] as HeroPreviewCase;

export function HeroBoundaryPreview() {
  const [selectedId, setSelectedId] = useState<HeroPreviewCase['id']>(DEFAULT_CASE.id);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const prefersReduced = useReducedMotion();

  const activeCase =
    HERO_PREVIEW_CASES.find((item) => item.id === selectedId) ?? DEFAULT_CASE;

  const activeStageIndex = HERO_PIPELINE_STAGES.findIndex(
    (stage) => stage.id === activeCase.activeStage,
  );

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') {
      nextIndex = (index + 1) % HERO_PREVIEW_CASES.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (index - 1 + HERO_PREVIEW_CASES.length) % HERO_PREVIEW_CASES.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = HERO_PREVIEW_CASES.length - 1;
    }

    if (nextIndex === null) return;
    event.preventDefault();
    const target = HERO_PREVIEW_CASES[nextIndex];
    if (!target) return;
    setSelectedId(target.id);
    tabRefs.current[nextIndex]?.focus();
  };

  return (
    <figure className={styles.figure} data-slot="hero" data-kind="product">
      <GlassSurface variant="panel" className={styles.panel}>
        <div className={styles.topBar}>
          <span className={styles.panelTitle}>Inside a single check</span>
          <div
            className={styles.tabs}
            role="tablist"
            aria-label="Illustrative evaluation outcomes"
          >
            {HERO_PREVIEW_CASES.map((item, index) => {
              const isSelected = item.id === activeCase.id;
              return (
                <button
                  key={item.id}
                  ref={(node) => {
                    tabRefs.current[index] = node;
                  }}
                  id={`hero-tab-${item.id}`}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  aria-controls={`hero-panel-${item.id}`}
                  tabIndex={isSelected ? 0 : -1}
                  className={cn(styles.tab, isSelected && styles.tabActive)}
                  onClick={() => setSelectedId(item.id)}
                  onKeyDown={(event) => handleTabKeyDown(event, index)}
                >
                  <span>{item.tabLabel}</span>
                  {isSelected && (
                    <m.span
                      layoutId="hero-preview-indicator"
                      className={styles.tabIndicator}
                      transition={{
                        duration: prefersReduced ? 0 : DURATION.short,
                        ease: EASE_OUT,
                      }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        </div>

        <ol className={styles.stageRail} aria-label="Inspection stages">
          {HERO_PIPELINE_STAGES.map((stage, index) => {
            const isActive = index === activeStageIndex;
            const isPassed = index < activeStageIndex;
            return (
              <li
                key={stage.id}
                className={cn(
                  styles.stageItem,
                  isPassed && styles.stageItemPassed,
                  isActive && styles.stageItemActive,
                )}
                aria-current={isActive ? 'step' : undefined}
              >
                <span className={styles.stageLabel}>{stage.label}</span>
              </li>
            );
          })}
        </ol>

        <div className={styles.body}>
          <AnimatePresence mode="wait" initial={false}>
            <m.div
              key={activeCase.id}
              id={`hero-panel-${activeCase.id}`}
              role="tabpanel"
              aria-labelledby={`hero-tab-${activeCase.id}`}
              initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
              transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
            >
              <dl className={styles.readoutList}>
                <div className={styles.row}>
                  <dt className={styles.term}>Request</dt>
                  <dd className={styles.detail}>
                    <code className={styles.codeText}>{activeCase.endpoint}</code>
                    <code className={styles.codeText}>{activeCase.actionSummary}</code>
                  </dd>
                </div>

                <div className={styles.row}>
                  <dt className={styles.term}>Decision</dt>
                  <dd className={styles.detail}>
                    <VerdictBadge label={activeCase.verdict} tone={activeCase.tone} />
                    <code className={styles.statusText}>{activeCase.httpStatus}</code>
                  </dd>
                </div>

                <div className={styles.row}>
                  <dt className={styles.term}>Reason</dt>
                  <dd className={styles.detail}>
                    <code className={styles.codeText}>{activeCase.reasonHeader}</code>
                    <span className={styles.mutedText}>({activeCase.layer})</span>
                  </dd>
                </div>

                <div className={styles.row}>
                  <dt className={styles.term}>Upstream</dt>
                  <dd className={styles.detail}>
                    <span className={styles.mutedText}>{activeCase.upstream}</span>
                  </dd>
                </div>

                <div className={styles.row}>
                  <dt className={styles.term}>Evidence</dt>
                  <dd className={styles.detail}>
                    <code className={styles.codeText}>{activeCase.receiptNote}</code>
                  </dd>
                </div>
              </dl>
            </m.div>
          </AnimatePresence>
        </div>

        <div className={styles.panelFooter}>
          <span className={styles.disclaimer}>Example preview, not a live backend</span>
          <a
            href={activeCase.sourceUrl}
            className={styles.sourceLink}
            target="_blank"
            rel="noopener noreferrer"
          >
            {activeCase.sourceLabel}
          </a>
        </div>
      </GlassSurface>

      <figcaption className={styles.caption}>
        Three documented outcomes from Watchman’s local examples: allow, block, and one-time approval.
      </figcaption>
    </figure>
  );
}
