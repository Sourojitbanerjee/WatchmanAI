import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { KeyboardEvent } from 'react';
import { ArrowUpRight } from 'lucide-react';
import { HERO_PIPELINE_STAGES, HERO_PREVIEW_CASES } from '../../data/heroPreview';
import type { HeroPreviewCase, HeroPreviewStage } from '../../data/heroPreview';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { tokenizeCode } from '../../lib/syntax';
import { BorderBeam, VerdictBadge } from '../ui';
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

export function HeroBoundaryPreview({ onToneChange }: HeroBoundaryPreviewProps) {
  const [selectedId, setSelectedId] = useState<HeroPreviewCase['id']>(DEFAULT_CASE.id);
  const [selectedStage, setSelectedStage] = useState<HeroPreviewStage>(DEFAULT_CASE.defaultStage);

  const outcomeRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const outcomeTrackRef = useRef<HTMLDivElement>(null);
  const outcomePillRef = useRef<HTMLSpanElement>(null);

  const stageRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const stageRailRef = useRef<HTMLDivElement>(null);
  const stageLineRef = useRef<HTMLSpanElement>(null);

  const snippetRef = useRef<HTMLDivElement>(null);
  const seamGroupRef = useRef<SVGGElement>(null);
  const hasMountedPillRef = useRef(false);
  const hasMountedLineRef = useRef(false);
  const hasMountedSnippetRef = useRef(false);

  const activeCase =
    HERO_PREVIEW_CASES.find((item) => item.id === selectedId) ?? DEFAULT_CASE;
  const activeStageDetail = activeCase.stages[selectedStage];
  const activeOutcomeIndex = HERO_PREVIEW_CASES.findIndex((item) => item.id === activeCase.id);
  const activeStageIndex = HERO_PIPELINE_STAGES.findIndex((item) => item.id === selectedStage);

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

  /* Smooth GSAP sliding pill for Block | Allow | Approve */
  useLayoutEffect(() => {
    const track = outcomeTrackRef.current;
    const pill = outcomePillRef.current;
    const activeBtn = outcomeRefs.current[activeOutcomeIndex];
    if (!track || !pill || !activeBtn) return;

    const place = (animate: boolean) => {
      const targetX = activeBtn.offsetLeft;
      const targetW = activeBtn.offsetWidth;
      if (!animate || prefersReducedMotion()) {
        gsap.set(pill, { x: targetX, width: targetW, opacity: 1 });
      } else {
        gsap.to(pill, {
          x: targetX,
          width: targetW,
          opacity: 1,
          duration: 0.36,
          ease: 'power3.out',
          overwrite: 'auto',
        });
      }
    };

    const ctx = gsap.context(() => {
      place(hasMountedPillRef.current);
      hasMountedPillRef.current = true;
    }, track);

    const ro = new ResizeObserver(() => place(false));
    ro.observe(track);

    return () => {
      ro.disconnect();
      ctx.revert();
    };
  }, [activeOutcomeIndex]);

  /* Smooth GSAP sliding underline for 01–04 trace tabs */
  useLayoutEffect(() => {
    const rail = stageRailRef.current;
    const line = stageLineRef.current;
    const activeBtn = stageRefs.current[activeStageIndex];
    if (!rail || !line || !activeBtn) return;

    const place = (animate: boolean) => {
      const targetX = activeBtn.offsetLeft;
      const targetW = activeBtn.offsetWidth;
      if (!animate || prefersReducedMotion()) {
        gsap.set(line, { x: targetX, width: targetW, opacity: 1 });
      } else {
        gsap.to(line, {
          x: targetX,
          width: targetW,
          opacity: 1,
          duration: 0.32,
          ease: 'power3.out',
          overwrite: 'auto',
        });
      }
    };

    const ctx = gsap.context(() => {
      place(hasMountedLineRef.current);
      hasMountedLineRef.current = true;
    }, rail);

    const ro = new ResizeObserver(() => place(false));
    ro.observe(rail);

    return () => {
      ro.disconnect();
      ctx.revert();
    };
  }, [activeStageIndex]);

  /* Subtle crossfade on stage / outcome change */
  useEffect(() => {
    const node = snippetRef.current;
    if (!node) return;
    if (!hasMountedSnippetRef.current) {
      hasMountedSnippetRef.current = true;
      return;
    }
    if (prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        node,
        { opacity: 0, y: 6 },
        { opacity: 1, y: 0, duration: 0.28, ease: 'power3.out', clearProps: 'transform,opacity' },
      );
    }, node);

    return () => ctx.revert();
  }, []);

  /* Tactile pulse on the central seam when switching outcome */
  useEffect(() => {
    const node = seamGroupRef.current;
    if (!node || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        node,
        { opacity: 0.55 },
        { opacity: 1, duration: 0.42, ease: 'power2.out', clearProps: 'opacity' },
      );
    }, node);

    return () => ctx.revert();
  }, []);

  const isBlock = activeCase.id === 'block';
  const isAllow = activeCase.id === 'allow';
  const isApprove = activeCase.id === 'approve';

  return (
    <figure className={styles.figure} data-slot="hero" data-kind="product">
      <div className={styles.panel}>
        <BorderBeam durationSec={12} />
        {/* Single clean header bar with tone dot + endpoint + Block|Allow|Approve pill switch */}
        <div className={styles.topBar}>
          <div className={styles.endpointWrap}>
            <span
              className={cn(
                styles.liveDot,
                isBlock && styles.dotBlock,
                isAllow && styles.dotAllow,
                isApprove && styles.dotApprove,
              )}
              aria-hidden="true"
            />
            <code className={styles.endpointText}>{activeCase.endpoint}</code>
            <span className={styles.endpointDivider} aria-hidden="true">/</span>
            <span className={styles.endpointSub}>{activeCase.layer}</span>
          </div>

          <div
            ref={outcomeTrackRef}
            className={styles.tabs}
            role="tablist"
            aria-label="Illustrative evaluation outcomes"
          >
            <span
              ref={outcomePillRef}
              className={styles.tabPill}
              aria-hidden="true"
            />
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
                  className={cn(styles.tab, isSelected && styles.tabActive)}
                  onClick={() => selectOutcome(item)}
                  onKeyDown={(event) => handleOutcomeKeyDown(event, index)}
                >
                  {item.tabLabel}
                </button>
              );
            })}
          </div>
        </div>

        {/* Spatial Watchman Seam SVG Gate — floats directly on obsidian glass */}
        <div className={styles.gateStage}>
          <svg
            className={styles.gateSvg}
            viewBox="0 0 640 144"
            role="img"
            aria-label={`Trace diagram: ${activeCase.actionSummary} encounters the Watchman boundary seam — ${activeCase.gateStateLabel}.`}
          >
            <defs>
              <filter id="wm-hero-seam-glow" x="-80%" y="-20%" width="260%" height="140%">
                <feGaussianBlur stdDeviation="2.4" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Quiet calibration horizon & seam axis */}
            <line x1="24" y1="61" x2="616" y2="61" className={styles.calLine} />
            <line x1="320" y1="18" x2="320" y2="132" className={styles.seamAxis} />

            {/* Gate label cleanly positioned above the core */}
            <text x="320" y="13" textAnchor="middle" className={styles.gateLabel}>
              Watchman Seam
            </text>

            {/* Agent node */}
            <rect x="24" y="35" width="164" height="52" rx="12" className={styles.node} />
            <text x="40" y="55" className={styles.nodeKicker}>AI AGENT</text>
            <text x="40" y="73" className={styles.nodeMono}>{agentCallLabel(activeCase.id)}</text>

            {/* Incoming signal path */}
            <line x1="188" y1="61" x2="274" y2="61" className={styles.wireActive} />
            <polygon points="270,56.5 278,61 270,65.5" className={styles.wireArrow} />

            {/* Watchman Bracket-Gate Core */}
            <g key={activeCase.id} ref={seamGroupRef}>
              <rect
                x="280"
                y="24"
                width="80"
                height="74"
                rx="14"
                className={cn(
                  styles.gateCore,
                  isBlock && styles.gateBlock,
                  isAllow && styles.gateAllow,
                  isApprove && styles.gateApprove,
                )}
              />
              <path
                d="M306 39h-8v44h8M334 39h8v44h-8"
                className={styles.gateBrackets}
              />
              <line
                x1="320"
                y1="32"
                x2="320"
                y2="90"
                filter="url(#wm-hero-seam-glow)"
                className={cn(
                  styles.gateSeam,
                  isBlock && styles.seamBlock,
                  isAllow && styles.seamAllow,
                  isApprove && styles.seamApprove,
                )}
              />
            </g>

            {/* Outgoing path to upstream */}
            <line
              x1="360"
              y1="61"
              x2="446"
              y2="61"
              className={cn(
                styles.outWire,
                isAllow && styles.outAllow,
                isBlock && styles.outBlock,
                isApprove && styles.outApprove,
              )}
            />
            {isBlock && (
              <g className={styles.stopMark}>
                <line x1="398" y1="54" x2="412" y2="68" />
                <line x1="412" y1="54" x2="398" y2="68" />
              </g>
            )}
            {isAllow && (
              <polygon points="442,56.5 450,61 442,65.5" className={styles.arrowAllow} />
            )}
            {isApprove && (
              <circle cx="405" cy="61" r="6" className={styles.holdRing} />
            )}

            {/* Upstream node */}
            <rect
              x="452"
              y="35"
              width="164"
              height="52"
              rx="12"
              className={cn(
                styles.node,
                isBlock && styles.nodeBlocked,
                isAllow && styles.nodeAllow,
                isApprove && styles.nodeApprove,
              )}
            />
            <text x="468" y="55" className={styles.nodeKicker}>UPSTREAM</text>
            <text
              x="468"
              y="73"
              className={cn(
                styles.nodeMono,
                isBlock && styles.textBlock,
                isAllow && styles.textAllow,
                isApprove && styles.textApprove,
              )}
            >
              {isBlock ? 'Not called' : isAllow ? '200 OK' : 'Held (grant)'}
            </text>

            {/* Receipt v2 side-channel branch with generous margin inside 640px */}
            <path d="M 320 98 L 320 124 L 348 124" className={styles.receiptWire} />
            <circle cx="320" cy="124" r="2.5" className={styles.receiptDot} />
            <text x="356" y="128" className={styles.receiptText}>
              {activeCase.receiptNote}
            </text>
          </svg>
        </div>

        {/* Minimal verdict strip */}
        <div className={styles.decisionRow}>
          <div className={styles.decisionLeft}>
            <VerdictBadge label={activeCase.verdict} tone={activeCase.tone} />
            <code className={styles.statusText}>{activeCase.httpStatus}</code>
            <span className={styles.reasonDivider} aria-hidden="true">·</span>
            <code className={styles.reasonCode}>{activeCase.reasonHeader}</code>
          </div>
          <span className={styles.upstreamLabel}>{activeCase.gateStateLabel}</span>
        </div>

        {/* Underline 01–04 trace tabs */}
        <div
          ref={stageRailRef}
          className={styles.stageRail}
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
                className={cn(styles.stageButton, isActive && styles.stageButtonActive)}
                onClick={() => setSelectedStage(stage.id)}
                onKeyDown={(event) => handleStageKeyDown(event, index)}
              >
                <span className={styles.stageIndex}>{stage.index}</span>
                <span className={styles.stageLabel}>{stage.label}</span>
              </button>
            );
          })}
          <span ref={stageLineRef} className={styles.stageUnderline} aria-hidden="true" />
        </div>

        {/* Flush syntax-highlighted readout (zero nested bordered boxes) */}
        <div
          id={`hero-panel-${activeCase.id}`}
          role="tabpanel"
          aria-labelledby={`hero-tab-${activeCase.id}`}
          className={styles.snippetPane}
        >
          <div
            key={`${activeCase.id}-${selectedStage}`}
            id="hero-stage-panel"
            ref={snippetRef}
            role="tabpanel"
            aria-labelledby={`hero-stage-tab-${selectedStage}`}
            className={styles.snippetInner}
          >
            <div className={styles.snippetMeta}>
              <span className={styles.snippetLabel}>{activeStageDetail.label}</span>
              <span className={styles.snippetLang}>{activeStageDetail.lang}</span>
            </div>
            <pre className={styles.snippetPre}>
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
            <p className={styles.snippetNote}>{activeStageDetail.summary}</p>
          </div>
        </div>

        {/* Honest fixture footer */}
        <div className={styles.panelFooter}>
          <span className={styles.disclaimer}>Illustrative local fixture · Not a live backend</span>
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

      <figcaption className={styles.caption}>
        Switch outcomes or trace stages 01–04 to inspect Watchman’s documented request, policy, and receipt v2 shapes.
      </figcaption>
    </figure>
  );
}
