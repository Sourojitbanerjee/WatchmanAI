import { useRef, useState } from 'react';
import type { KeyboardEvent, MouseEvent } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { ArrowUpRight } from 'lucide-react';
import { HERO_PIPELINE_STAGES, HERO_PREVIEW_CASES } from '../../data/heroPreview';
import type { HeroPreviewCase, HeroPreviewStage } from '../../data/heroPreview';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { tokenizeCode } from '../../lib/syntax';
import { LottieSeal, ThreeBoundaryStage, VerdictBadge } from '../ui';
import styles from './HeroBoundaryPreview.module.css';

interface HeroBoundaryPreviewProps {
  onToneChange?: (id: HeroPreviewCase['id']) => void;
}

const DEFAULT_CASE = HERO_PREVIEW_CASES[0] as HeroPreviewCase;

const TOKEN_CLS = {
  plain: undefined,
  key: 'tok-key',
  str: 'tok-str',
  num: 'tok-num',
  bool: 'tok-bool',
  comment: 'tok-comment',
  punct: 'tok-punct',
  flag: 'tok-flag',
  header: 'tok-header',
} as const;

function agentCallLabel(id: HeroPreviewCase['id']): string {
  switch (id) {
    case 'allow':
      return 'search()';
    case 'block':
      return 'dangerous_tool()';
    case 'approve':
      return 'ask_tool()';
  }
}

function upstreamCallLabel(id: HeroPreviewCase['id']): string {
  switch (id) {
    case 'allow':
      return '200 OK · Forwarded';
    case 'block':
      return 'Not called';
    case 'approve':
      return 'Held · Grant';
  }
}

/**
 * Luxury minimal Watchman Hardware Boundary Showcase:
 * Opaque machined obsidian chassis framing a live Three.js optical gate (`ThreeBoundaryStage`),
 * animated vector Lottie seal (`LottieSeal`), spring-interpolated outcome pills,
 * and crisp inline syntax trace — zero muddy overlap or wireframe box clutter.
 */
export function HeroBoundaryPreview({ onToneChange }: HeroBoundaryPreviewProps) {
  const [selectedId, setSelectedId] = useState<HeroPreviewCase['id']>(DEFAULT_CASE.id);
  const [selectedStage, setSelectedStage] = useState<HeroPreviewStage>(DEFAULT_CASE.defaultStage);
  const outcomeRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const stageRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const chassisRef = useRef<HTMLDivElement>(null);
  const prefersReduced = useReducedMotion();

  const onGlassMove = (e: MouseEvent<HTMLDivElement>) => {
    const el = chassisRef.current;
    if (!el || prefersReduced) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty('--gx', `${((e.clientX - rect.left) / rect.width) * 100}%`);
    el.style.setProperty('--gy', `${((e.clientY - rect.top) / rect.height) * 100}%`);
  };

  const activeCase =
    HERO_PREVIEW_CASES.find((item) => item.id === selectedId) ?? DEFAULT_CASE;
  const activeStageDetail = activeCase.stages[selectedStage];

  const selectOutcome = (next: HeroPreviewCase) => {
    setSelectedId(next.id);
    setSelectedStage(next.defaultStage);
    onToneChange?.(next.id);
  };

  const handleOutcomeKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % HERO_PREVIEW_CASES.length;
    else if (event.key === 'ArrowLeft')
      nextIndex = (index - 1 + HERO_PREVIEW_CASES.length) % HERO_PREVIEW_CASES.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = HERO_PREVIEW_CASES.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    const target = HERO_PREVIEW_CASES[nextIndex];
    if (!target) return;
    selectOutcome(target);
    outcomeRefs.current[nextIndex]?.focus();
  };

  const handleStageKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % HERO_PIPELINE_STAGES.length;
    else if (event.key === 'ArrowLeft')
      nextIndex = (index - 1 + HERO_PIPELINE_STAGES.length) % HERO_PIPELINE_STAGES.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = HERO_PIPELINE_STAGES.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    const target = HERO_PIPELINE_STAGES[nextIndex];
    if (!target) return;
    setSelectedStage(target.id);
    stageRefs.current[nextIndex]?.focus();
  };

  return (
    <figure className={styles.figure} data-slot="hero" data-kind="product">
      <div
        ref={chassisRef}
        onMouseMove={onGlassMove}
        className={styles.chassis}
        data-tone={activeCase.id}
      >
        {/* Multi-layer Apple Liquid Glass Fresnel rim & dynamic caustic sheen */}
        <span className={styles.fresnelRing} aria-hidden="true" />
        <span className={styles.liquidSheen} aria-hidden="true" />
        <span className={styles.specularRim} aria-hidden="true" />

        {/* Band 1: Lottie seal + endpoint + crisp monochrome pill switcher */}
        <div className={styles.header}>
          <div className={styles.identity}>
            <LottieSeal tone={activeCase.id} size={24} />
            <div className={styles.identityText}>
              <code className={styles.endpoint}>{activeCase.endpoint}</code>
              <span className={styles.layer}>{activeCase.layer}</span>
            </div>
          </div>

          <div
            className={styles.segmented}
            role="tablist"
            aria-label="Boundary enforcement outcomes"
          >
            {HERO_PREVIEW_CASES.map((item, index) => {
              const isSelected = item.id === activeCase.id;
              return (
                <button
                  key={item.id}
                  ref={(node) => {
                    outcomeRefs.current[index] = node;
                  }}
                  id={`hero-tab-${item.id}`}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  aria-controls={`hero-panel-${item.id}`}
                  tabIndex={isSelected ? 0 : -1}
                  className={cn(styles.segBtn, isSelected && styles.segBtnActive)}
                  onClick={() => selectOutcome(item)}
                  onKeyDown={(event) => handleOutcomeKeyDown(event, index)}
                >
                  {isSelected && (
                    <m.span
                      layoutId="hero-outcome-pill"
                      className={styles.segPill}
                      transition={{
                        duration: prefersReduced ? 0 : 0.34,
                        ease: EASE_OUT,
                      }}
                    />
                  )}
                  <span className={styles.segLabel}>{item.tabLabel}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Band 2: Sculpted real-time 3D Optical Boundary Gate viewport */}
        <div className={styles.stageInset}>
          <ThreeBoundaryStage
            tone={activeCase.id}
            agentLabel={agentCallLabel(activeCase.id)}
            upstreamLabel={upstreamCallLabel(activeCase.id)}
          />
        </div>

        {/* Band 3: Minimal trace tabs + inline verdict + razor-sharp readout */}
        <div className={styles.traceSection}>
          <div className={styles.traceBar}>
            <div
              className={styles.stageTabs}
              role="tablist"
              aria-label="Inspection trace stages"
            >
              {HERO_PIPELINE_STAGES.map((stage, index) => {
                const isActive = stage.id === selectedStage;
                return (
                  <button
                    key={stage.id}
                    ref={(node) => {
                      stageRefs.current[index] = node;
                    }}
                    id={`hero-stage-tab-${stage.id}`}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    aria-controls="hero-stage-panel"
                    tabIndex={isActive ? 0 : -1}
                    className={cn(styles.stageBtn, isActive && styles.stageBtnActive)}
                    onClick={() => setSelectedStage(stage.id)}
                    onKeyDown={(event) => handleStageKeyDown(event, index)}
                  >
                    <span className={styles.stageNum}>{stage.index}</span>
                    <span>{stage.label}</span>
                    {isActive && (
                      <m.span
                        layoutId="hero-stage-underline"
                        className={styles.stageUnderline}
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

            <div className={styles.verdictCluster}>
              <VerdictBadge
                label={
                  activeCase.verdict === 'REQUIRE_APPROVAL'
                    ? 'APPROVAL'
                    : activeCase.verdict
                }
                tone={activeCase.tone}
              />
              <code className={styles.httpCode}>{activeCase.httpStatus}</code>
            </div>
          </div>

          <div
            id={`hero-panel-${activeCase.id}`}
            role="tabpanel"
            aria-labelledby={`hero-tab-${activeCase.id}`}
            className={styles.readoutPlane}
          >
            <AnimatePresence mode="wait" initial={false}>
              <m.div
                key={`${activeCase.id}-${selectedStage}`}
                id="hero-stage-panel"
                role="tabpanel"
                aria-labelledby={`hero-stage-tab-${selectedStage}`}
                initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 5 }}
                animate={{ opacity: 1, y: 0 }}
                exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
                transition={{
                  duration: prefersReduced ? 0 : 0.2,
                  ease: EASE_OUT,
                }}
                className={styles.readoutInner}
              >
                <div className={styles.readoutHead}>
                  <span className={styles.readoutTitle}>{activeStageDetail.label}</span>
                  <span className={styles.readoutLang}>{activeStageDetail.lang}</span>
                </div>
                <pre className={styles.codePre}>
                  <code>
                    {tokenizeCode(activeStageDetail.code, activeStageDetail.lang).map((tok, i) => {
                      const cls = TOKEN_CLS[tok.kind];
                      return cls ? (
                        <span key={i} className={cls}>
                          {tok.value}
                        </span>
                      ) : (
                        tok.value
                      );
                    })}
                  </code>
                </pre>
                <p className={styles.readoutSummary}>{activeStageDetail.summary}</p>
              </m.div>
            </AnimatePresence>
          </div>
        </div>

        {/* Band 4: Whisper-quiet fixture provenance line */}
        <div className={styles.footer}>
          <span className={styles.fixtureMeta}>
            Illustrative local fixture · {activeCase.receiptNote}
          </span>
          <a
            href={activeCase.sourceUrl}
            className={styles.sourceLink}
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>{activeCase.sourceLabel}</span>
            <ArrowUpRight size={12} strokeWidth={1.6} aria-hidden="true" />
          </a>
        </div>
      </div>
    </figure>
  );
}
