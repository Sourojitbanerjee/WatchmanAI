import { useCallback, useEffect, useRef, useState } from 'react';
import type { KeyboardEvent } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Terminal,
  XCircle,
} from 'lucide-react';
import {
  DEMO_SCENARIOS,
  DEMO_SOURCE_GROUPS,
  DEMO_STAGES,
} from '../../data/demoScenarios';
import type { DemoScenario, DemoStageMeta } from '../../data/demoScenarios';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { CodeBlock, SectionShell, VerdictBadge } from '../ui';
import styles from './SecurityDemoSection.module.css';

const DEFAULT_SCENARIO = DEMO_SCENARIOS[0] as DemoScenario;
const REPLAY_INTERVAL_MS = 950;
const COLLAPSE_LINE_THRESHOLD = 9;

const PRECEDENCE_ORDER = [
  { rank: 1, verdict: 'KILL_SWITCH', label: 'Emergency stop' },
  { rank: 2, verdict: 'CONTAIN', label: 'Runtime isolation' },
  { rank: 3, verdict: 'BLOCK', label: 'Deny action' },
  { rank: 4, verdict: 'REQUIRE_APPROVAL', label: 'Operator grant' },
  { rank: 5, verdict: 'WARN', label: 'Allow + alert' },
  { rank: 6, verdict: 'ALLOW', label: 'Permit call' },
] as const;

function shortVerdictLabel(verdict: DemoScenario['verdict']): string {
  return verdict === 'REQUIRE_APPROVAL' ? 'APPROVAL' : verdict;
}

function dotToneClass(tone: DemoScenario['tone']): string | undefined {
  switch (tone) {
    case 'allow':
      return styles.dotAllow;
    case 'warn':
      return styles.dotWarn;
    case 'block':
      return styles.dotBlock;
    case 'approve':
      return styles.dotApprove;
    default:
      return undefined;
  }
}

function parseEndpointParts(endpoint: string): { method: string; url: string } {
  const idx = endpoint.indexOf(' ');
  if (idx === -1) return { method: 'REQ', url: endpoint };
  return { method: endpoint.slice(0, idx), url: endpoint.slice(idx + 1) };
}

function stageCheckStatus(layer: string, verdict: DemoScenario['verdict'], isLast: boolean) {
  if (layer.toLowerCase().includes('allow')) return 'pass';
  if (layer.toLowerCase().includes('block')) return 'block';
  if (!isLast) return 'pass';
  if (verdict === 'BLOCK') return 'block';
  if (verdict === 'WARN') return 'warn';
  if (verdict === 'REQUIRE_APPROVAL') return 'approve';
  return 'pass';
}

interface CompactCodeFrameProps {
  code: string;
  title?: string;
  note?: string;
  language?: 'json' | 'yaml' | 'shell' | 'http';
  lineNumbers?: boolean;
  fadeRight?: boolean;
}

function CompactCodeFrame({
  code,
  title,
  note,
  language,
  lineNumbers = false,
  fadeRight = false,
}: CompactCodeFrameProps) {
  const lineCount = code.split('\n').length;
  const isCollapsible = lineCount > COLLAPSE_LINE_THRESHOLD;
  const [expanded, setExpanded] = useState(false);

  return (
    <div className={styles.codeSurface}>
      <div
        className={cn(
          styles.codeViewport,
          isCollapsible && !expanded && styles.codeViewportCollapsed,
          fadeRight && !expanded && styles.codeViewportFadeRight,
        )}
      >
        <CodeBlock
          code={code}
          title={title}
          note={note}
          language={language}
          lineNumbers={lineNumbers}
          className={styles.flatCodeBlock}
        />
      </div>
      {isCollapsible && (
        <button
          type="button"
          className={styles.expandToggle}
          aria-expanded={expanded}
          onClick={() => setExpanded((prev) => !prev)}
        >
          {expanded ? (
            <>
              <ChevronUp size={13} strokeWidth={1.6} aria-hidden="true" />
              <span>Collapse snippet ({lineCount} lines)</span>
            </>
          ) : (
            <>
              <ChevronDown size={13} strokeWidth={1.6} aria-hidden="true" />
              <span>Expand full snippet ({lineCount} lines)</span>
            </>
          )}
        </button>
      )}
    </div>
  );
}

export function SecurityDemoSection() {
  const [scenarioId, setScenarioId] = useState<string>(DEFAULT_SCENARIO.id);
  const [stageIndex, setStageIndex] = useState<number>(3);
  const [replaying, setReplaying] = useState<boolean>(false);

  const sectionRootRef = useRef<HTMLDivElement | null>(null);
  const workbenchRef = useRef<HTMLDivElement | null>(null);
  const stagePanelRef = useRef<HTMLDivElement | null>(null);
  const statusScrambleRef = useRef<HTMLSpanElement | null>(null);
  const reasonScrambleRef = useRef<HTMLSpanElement | null>(null);
  const stageRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const replayTimerRef = useRef<number | null>(null);
  const prevScenarioRef = useRef<string>(DEFAULT_SCENARIO.id);
  const prevStageRef = useRef<number>(3);

  const scenarioIdx = Math.max(
    0,
    DEMO_SCENARIOS.findIndex((item) => item.id === scenarioId),
  );
  const scenario = DEMO_SCENARIOS[scenarioIdx] ?? DEFAULT_SCENARIO;
  const activeStage = (DEMO_STAGES[stageIndex] ?? DEMO_STAGES[0]) as DemoStageMeta;
  const endpointParts = parseEndpointParts(scenario.endpoint);
  const focalReason =
    scenario.evidenceReasonCode === '(none)' ? scenario.evidenceOutcome : scenario.evidenceReasonCode;

  const stopReplay = useCallback(() => {
    if (replayTimerRef.current !== null) {
      window.clearInterval(replayTimerRef.current);
      replayTimerRef.current = null;
    }
    setReplaying(false);
  }, []);

  useEffect(() => stopReplay, [stopReplay]);

  // GSAP ScrollTrigger entrance reveal for the hairline bento workbench
  useEffect(() => {
    const root = sectionRootRef.current;
    const bench = workbenchRef.current;
    if (!root || !bench || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        bench,
        { opacity: 0, y: 24 },
        {
          opacity: 1,
          y: 0,
          duration: 0.72,
          ease: 'power3.out',
          clearProps: 'transform',
          scrollTrigger: {
            trigger: bench,
            start: 'top 85%',
            once: true,
          },
        },
      );
    }, root);

    return () => ctx.revert();
  }, []);

  // GSAP stage panel crossfade + crisp motion settle
  useEffect(() => {
    const panel = stagePanelRef.current;
    if (!panel || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        panel,
        { opacity: 0.35, y: 6 },
        { opacity: 1, y: 0, duration: 0.28, ease: 'power3.out', clearProps: 'transform' },
      );
    }, panel);

    return () => ctx.revert();
  }, []);

  // GSAP ScrambleText micro-animation on HTTP status & reason code when changing scenario or hitting stage 04 Decision
  useEffect(() => {
    const changedScenario = prevScenarioRef.current !== scenario.id;
    const enteredDecision = prevStageRef.current !== 3 && stageIndex === 3;
    prevScenarioRef.current = scenario.id;
    prevStageRef.current = stageIndex;

    const statusEl = statusScrambleRef.current;
    const reasonEl = reasonScrambleRef.current;
    if (!statusEl || !reasonEl) return;

    if (prefersReducedMotion() || (!changedScenario && !enteredDecision)) {
      statusEl.textContent = scenario.httpStatus;
      reasonEl.textContent = focalReason;
      return;
    }

    const ctx = gsap.context(() => {
      gsap.to(statusEl, {
        duration: 0.42,
        ease: 'none',
        scrambleText: {
          text: scenario.httpStatus,
          chars: '0123456789HTP ',
          speed: 0.85,
          revealDelay: 0.04,
        },
      });
      gsap.to(reasonEl, {
        duration: 0.48,
        ease: 'none',
        scrambleText: {
          text: focalReason,
          chars: 'abcdefghijklmnopqrstuvwxyz_',
          speed: 0.9,
          revealDelay: 0.06,
        },
      });
    }, sectionRootRef);

    return () => ctx.revert();
  }, [scenario.id, scenario.httpStatus, focalReason, stageIndex]);

  const handleSelectScenario = (id: string) => {
    stopReplay();
    setScenarioId(id);
    setStageIndex(0);
  };

  const handleSelectStage = (index: number) => {
    stopReplay();
    setStageIndex(index);
  };

  const handleReplay = () => {
    if (replaying) {
      stopReplay();
      return;
    }
    if (prefersReducedMotion()) {
      setStageIndex(DEMO_STAGES.length - 1);
      return;
    }
    stopReplay();
    setStageIndex(0);
    setReplaying(true);
    let current = 0;
    replayTimerRef.current = window.setInterval(() => {
      current += 1;
      if (current >= DEMO_STAGES.length - 1) {
        setStageIndex(DEMO_STAGES.length - 1);
        stopReplay();
      } else {
        setStageIndex(current);
      }
    }, REPLAY_INTERVAL_MS);
  };

  const handleStageKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % DEMO_STAGES.length;
    else if (event.key === 'ArrowLeft')
      nextIndex = (index - 1 + DEMO_STAGES.length) % DEMO_STAGES.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = DEMO_STAGES.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    handleSelectStage(nextIndex);
    stageRefs.current[nextIndex]?.focus();
  };

  const progressScale = (stageIndex + 1) / DEMO_STAGES.length;

  return (
    <SectionShell
      id="demo"
      headingId="demo-heading"
      eyebrow="Interactive walkthrough"
      title="Walk a request"
      mutedTitle="through the boundary."
      lead="Step through seven documented fixtures inside Watchman’s inspection bench to inspect payloads, layer checks, YAML policy rules, wire headers, and receipt schema v2 output."
      surface="paper"
      ruleTop
      showSeam
    >
      <div ref={sectionRootRef}>
        <div className={styles.disclaimerBar}>
          <p className={styles.disclaimerText}>
            Interactive local walkthrough running purely in your browser. It does not invoke a live Watchman server; receipt hashes and signatures are structural placeholders only.
          </p>
          <a
            href={scenario.sourceUrl}
            className={styles.disclaimerLink}
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>Source: {scenario.sourceLabel}</span>
            <ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" />
          </a>
        </div>

        {/* Framer pure #000000 hair-thin bento workbench */}
        <div ref={workbenchRef} className={styles.workbench}>
          {/* Single-axis top bar — no nested browser pill chrome */}
          <div className={styles.topBar}>
            <div className={styles.pathMeta}>
              <span className={styles.pathMuted}>inspector</span>
              <span className={styles.pathSep} aria-hidden="true">/</span>
              <span className={styles.pathSeg}>{scenario.group}</span>
              <span className={styles.pathSep} aria-hidden="true">/</span>
              <code className={styles.pathId}>{scenario.id}</code>
              <span className={styles.transportTag}>{scenario.transport}</span>
            </div>

            <div className={styles.topRight}>
              <span className={styles.counterText}>
                {String(scenarioIdx + 1).padStart(2, '0')} / {String(DEMO_SCENARIOS.length).padStart(2, '0')}
              </span>
              <div className={styles.controls}>
                <button
                  type="button"
                  className={cn(styles.ctrlButton, replaying && styles.ctrlActive)}
                  onClick={handleReplay}
                  aria-label={replaying ? 'Stop scenario replay' : 'Replay scenario stages'}
                >
                  {replaying ? (
                    <>
                      <Pause size={12} strokeWidth={1.7} aria-hidden="true" />
                      <span>Pause</span>
                    </>
                  ) : (
                    <>
                      <Play size={12} strokeWidth={1.7} aria-hidden="true" />
                      <span>Replay</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  className={styles.ctrlButton}
                  disabled={stageIndex === 0}
                  aria-label="Previous stage"
                  onClick={() => handleSelectStage(Math.max(0, stageIndex - 1))}
                >
                  <ChevronLeft size={14} strokeWidth={1.6} aria-hidden="true" />
                  <span className={styles.ctrlLabel}>Prev</span>
                </button>
                <button
                  type="button"
                  className={styles.ctrlButton}
                  disabled={stageIndex === DEMO_STAGES.length - 1}
                  aria-label="Next stage"
                  onClick={() =>
                    handleSelectStage(Math.min(DEMO_STAGES.length - 1, stageIndex + 1))
                  }
                >
                  <span className={styles.ctrlLabel}>Next</span>
                  <ChevronRight size={14} strokeWidth={1.6} aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>

          <div className={styles.benchGrid}>
            {/* Left scenario rail */}
            <aside className={styles.rail} aria-label="Documented scenarios">
              {DEMO_SOURCE_GROUPS.map((group) => {
                const items = DEMO_SCENARIOS.filter((entry) => entry.group === group.id);
                return (
                  <div key={group.id} className={styles.railGroup}>
                    <div className={styles.railHeading}>
                      <span className={styles.railTitle}>{group.title}</span>
                      <span className={styles.railNote}>{group.note}</span>
                    </div>
                    <fieldset className={styles.scenarioList}>
                      <legend className="sr-only">{group.title}</legend>
                      {items.map((item) => {
                        const isSelected = item.id === scenario.id;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            aria-pressed={isSelected}
                            className={cn(
                              styles.scenarioButton,
                              isSelected && styles.scenarioActive,
                            )}
                            onClick={() => handleSelectScenario(item.id)}
                          >
                            {isSelected && (
                              <span className={styles.scenarioActiveBar} aria-hidden="true" />
                            )}
                            <span className={styles.scenarioMeta}>
                              <span className={styles.scenarioName}>{item.name}</span>
                              <code className={styles.scenarioTarget}>{item.shortTarget}</code>
                            </span>
                            <span className={styles.verdictText}>
                              <span
                                className={cn(styles.verdictDot, dotToneClass(item.tone))}
                                aria-hidden="true"
                              />
                              <span>{shortVerdictLabel(item.verdict)}</span>
                            </span>
                          </button>
                        );
                      })}
                    </fieldset>
                  </div>
                );
              })}
            </aside>

            {/* Right Framer hairline bento workspace */}
            <div className={styles.workspace}>
              {/* Focal status readout header */}
              <div className={styles.focalHeader}>
                <div className={styles.focalLeft}>
                  <h3 className={styles.scenarioTitle}>{scenario.name}</h3>
                  <div className={styles.endpointLine}>
                    <span className={styles.httpMethod}>{endpointParts.method}</span>
                    <code className={styles.scenarioEndpoint}>{endpointParts.url}</code>
                  </div>
                </div>

                <div className={styles.focalRight}>
                  <div className={styles.focalStatusLine}>
                    <span className={styles.focalStatus}>
                      <span ref={statusScrambleRef} aria-hidden="true">
                        {scenario.httpStatus}
                      </span>
                      <span className="sr-only">{scenario.httpStatus}</span>
                    </span>
                    <VerdictBadge label={scenario.verdict} tone={scenario.tone} />
                  </div>
                  <code
                    className={cn(
                      styles.focalReason,
                      scenario.tone === 'block' && styles.toneBlock,
                      scenario.tone === 'warn' && styles.toneWarn,
                      scenario.tone === 'allow' && styles.toneAllow,
                      scenario.tone === 'approve' && styles.toneApprove,
                    )}
                  >
                    <span ref={reasonScrambleRef} aria-hidden="true">
                      {focalReason}
                    </span>
                    <span className="sr-only">{focalReason}</span>
                  </code>
                </div>
              </div>

              {/* Connected 5-stage hairline spine */}
              <div className={styles.spineWrap}>
                <div className={styles.spineProgressTrack} aria-hidden="true">
                  <div
                    className={styles.spineProgressFill}
                    style={{ transform: `scaleX(${progressScale})` }}
                  />
                </div>
                <ol
                  className={styles.spineList}
                  role="tablist"
                  aria-label="Five inspection stages"
                >
                  {DEMO_STAGES.map((stage, idx) => {
                    const isActive = idx === stageIndex;
                    const isPassed = idx < stageIndex;
                    return (
                      <li key={stage.id} className={styles.spineItem} role="presentation">
                        <button
                          ref={(node) => {
                            stageRefs.current[idx] = node;
                          }}
                          id={`demo-stage-tab-${stage.id}`}
                          type="button"
                          role="tab"
                          aria-selected={isActive}
                          aria-current={isActive ? 'step' : undefined}
                          aria-controls={`demo-stage-panel-${stage.id}`}
                          tabIndex={isActive ? 0 : -1}
                          className={cn(
                            styles.spineButton,
                            isPassed && styles.spineButtonPassed,
                            isActive && styles.spineButtonActive,
                          )}
                          onClick={() => handleSelectStage(idx)}
                          onKeyDown={(event) => handleStageKeyDown(event, idx)}
                        >
                          <span className={styles.spineIndex}>{stage.index}</span>
                          <span className={styles.spineLabel}>{stage.label}</span>
                        </button>
                      </li>
                    );
                  })}
                </ol>
              </div>

              {/* De-boxed stage panel */}
              <div className={styles.stageBody}>
                <div
                  key={`${scenario.id}-${activeStage.id}`}
                  ref={stagePanelRef}
                  id={`demo-stage-panel-${activeStage.id}`}
                  role="tabpanel"
                  aria-labelledby={`demo-stage-tab-${activeStage.id}`}
                  className={styles.stageContent}
                >
                  {activeStage.id === 'action' && (
                    <div className={styles.stageSplit}>
                      <div className={styles.stageIntroCol}>
                        <span className={styles.cellKicker}>01 · Request envelope</span>
                        <h4 className={styles.stageHeading}>Agent action envelope</h4>
                        <p className={styles.stageProse}>{scenario.actionSummary}</p>
                        <div className={styles.routeFlow}>
                          <span className={styles.routeNode}>Agent</span>
                          <ArrowRight size={12} strokeWidth={1.5} className={styles.routeArrow} aria-hidden="true" />
                          <span className={styles.routeNodeAccent}>Watchman</span>
                          <ArrowRight size={12} strokeWidth={1.5} className={styles.routeArrow} aria-hidden="true" />
                          <code className={styles.routeNode}>{scenario.shortTarget}</code>
                        </div>
                        <p className={styles.stageNote}>
                          {scenario.payloadNote ??
                            `Transport: ${scenario.transport}. Sanitized static fixture payload (no live request sent).`}
                        </p>
                      </div>

                      <div className={styles.stageCodeCol}>
                        <CompactCodeFrame
                          key={`${scenario.id}-action`}
                          code={scenario.payload}
                          title={scenario.payloadTitle}
                          lineNumbers
                          fadeRight
                        />
                      </div>
                    </div>
                  )}

                  {activeStage.id === 'inspection' && (
                    <div className={styles.stagePad}>
                      <div className={styles.stageHeadBlock}>
                        <span className={styles.cellKicker}>02 · Inspection pipeline</span>
                        <h4 className={styles.stageHeading}>{scenario.inspectionTitle}</h4>
                        <p className={styles.stageProse}>{scenario.inspectionSummary}</p>
                      </div>

                      <div className={styles.waterfall}>
                        <div className={styles.waterfallHead}>
                          <span>Layer</span>
                          <span>Result</span>
                        </div>
                        <ol className={styles.waterfallList}>
                          {scenario.inspectionLayers.map((layer, i) => {
                            const status = stageCheckStatus(
                              layer,
                              scenario.verdict,
                              i === scenario.inspectionLayers.length - 1,
                            );
                            return (
                              <li key={layer} className={styles.waterfallRow}>
                                <span className={styles.waterfallIdx}>0{i + 1}</span>
                                <code className={styles.waterfallName}>{layer}</code>
                                <span
                                  className={cn(
                                    styles.waterfallStatus,
                                    status === 'pass' && styles.toneAllow,
                                    status === 'warn' && styles.toneWarn,
                                    status === 'block' && styles.toneBlock,
                                    status === 'approve' && styles.toneApprove,
                                  )}
                                >
                                  {status === 'pass'
                                    ? 'PASS'
                                    : status === 'warn'
                                      ? 'WARN'
                                      : status === 'approve'
                                        ? 'HOLD'
                                        : 'STOP'}
                                </span>
                              </li>
                            );
                          })}
                        </ol>
                      </div>

                      <p className={styles.stageCaveat}>{scenario.inspectionCaveat}</p>
                    </div>
                  )}

                  {activeStage.id === 'policy' && (
                    <div className={styles.bentoSplit}>
                      <div className={styles.splitMain}>
                        <div className={styles.stageHeadBlock}>
                          <span className={styles.cellKicker}>03 · Policy evaluation</span>
                          <h4 className={styles.stageHeading}>{scenario.policyTitle}</h4>
                          <p className={styles.stageProse}>{scenario.policySummary}</p>
                        </div>
                        <CompactCodeFrame
                          key={`${scenario.id}-policy`}
                          code={scenario.policyExcerpt}
                          title={scenario.policyConfigTitle}
                          language="yaml"
                          lineNumbers
                          note="Policy evaluation is deterministic and kept separate from detection heuristics."
                        />
                      </div>

                      <div className={styles.splitSide}>
                        <span className={styles.cellKicker}>Decision precedence</span>
                        <ol className={styles.precList}>
                          {PRECEDENCE_ORDER.map((item) => {
                            const isMatch = item.verdict === scenario.verdict;
                            return (
                              <li
                                key={item.verdict}
                                className={cn(
                                  styles.precRow,
                                  isMatch && styles.precRowActive,
                                  isMatch && scenario.tone === 'block' && styles.precBlock,
                                  isMatch && scenario.tone === 'warn' && styles.precWarn,
                                  isMatch && scenario.tone === 'allow' && styles.precAllow,
                                  isMatch && scenario.tone === 'approve' && styles.precApprove,
                                )}
                              >
                                <span className={styles.precRank}>{item.rank}</span>
                                <code className={styles.precCode}>{item.verdict}</code>
                                <span className={styles.precLabel}>
                                  {isMatch ? 'Active' : item.label}
                                </span>
                              </li>
                            );
                          })}
                        </ol>
                      </div>
                    </div>
                  )}

                  {activeStage.id === 'decision' && (
                    <div className={styles.bentoSplit}>
                      <div className={styles.splitMain}>
                        <div className={styles.dispositionSummary}>
                          <div className={styles.dispositionRow}>
                            {scenario.tone === 'block' ? (
                              <ShieldX size={18} strokeWidth={1.6} className={styles.iconBlock} aria-hidden="true" />
                            ) : scenario.tone === 'allow' ? (
                              <ShieldCheck size={18} strokeWidth={1.6} className={styles.iconAllow} aria-hidden="true" />
                            ) : scenario.tone === 'approve' ? (
                              <ShieldAlert size={18} strokeWidth={1.6} className={styles.iconApprove} aria-hidden="true" />
                            ) : (
                              <CheckCircle2 size={18} strokeWidth={1.6} className={styles.iconWarn} aria-hidden="true" />
                            )}
                            <span className={styles.dispositionOutcome}>
                              {scenario.upstreamLabel}
                            </span>
                          </div>
                          <p className={styles.stageProse}>{scenario.upstreamDetail}</p>
                        </div>

                        <table className={styles.headerTable}>
                          <thead>
                            <tr>
                              <th scope="col">Header</th>
                              <th scope="col">Emitted value</th>
                            </tr>
                          </thead>
                          <tbody>
                            {scenario.headers.map((h) => (
                              <tr key={h.name}>
                                <td className={styles.headerName}>{h.name}</td>
                                <td className={styles.headerValue}>{h.value}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div className={styles.splitSideFlush}>
                        <CompactCodeFrame
                          key={`${scenario.id}-decision`}
                          code={scenario.responseBody}
                          title={scenario.responseBodyTitle}
                          language="json"
                          fadeRight
                          note="Static representation of documented local fixture behavior."
                        />
                      </div>
                    </div>
                  )}

                  {activeStage.id === 'evidence' && (
                    <div className={styles.bentoSplit}>
                      <div className={styles.splitMainFlush}>
                        <div className={styles.stageHeadBlockPad}>
                          <span className={styles.cellKicker}>05 · Receipt schema v2</span>
                          <h4 className={styles.stageHeading}>Signed hash-chained record</h4>
                          <p className={styles.stageProse}>{scenario.evidenceSummary}</p>
                        </div>
                        <CompactCodeFrame
                          key={`${scenario.id}-evidence`}
                          code={scenario.evidenceRecord}
                          title="Illustrative receipt (schema_version: 2)"
                          language="json"
                          lineNumbers
                          fadeRight
                          note="Placeholder digests and signatures only; not cryptographic proof. Legacy v1 receipts remain verifiable."
                        />
                      </div>

                      <div className={styles.splitSide}>
                        <span className={styles.cellKicker}>Key integrity fields</span>
                        <dl className={styles.fieldList}>
                          <div className={styles.fieldRow}>
                            <dt>Domain prefix</dt>
                            <dd><code>watchman-receipt-core-v2</code></dd>
                          </div>
                          <div className={styles.fieldRow}>
                            <dt>Outcome</dt>
                            <dd><code>{scenario.evidenceOutcome}</code></dd>
                          </div>
                          <div className={styles.fieldRow}>
                            <dt>Reason code</dt>
                            <dd><code>{scenario.evidenceReasonCode}</code></dd>
                          </div>
                          <div className={styles.fieldRow}>
                            <dt>Key purpose</dt>
                            <dd><code>receipt-signing</code></dd>
                          </div>
                        </dl>

                        <div className={styles.reproWrap}>
                          <span className={styles.reproLabel}>
                            <Terminal size={13} strokeWidth={1.5} aria-hidden="true" />
                            <span>Run against real Watchman binary</span>
                          </span>
                          <CompactCodeFrame
                            key={`${scenario.id}-repro`}
                            code={scenario.reproduceCmd}
                            title="Local command"
                            language="shell"
                          />
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Persistent single-axis outcome strip */}
              <div className={styles.outcomeStrip} aria-live="polite">
                <div className={styles.outcomeCell}>
                  <span className={styles.outcomeKey}>Decision</span>
                  <div className={styles.outcomeVal}>
                    <VerdictBadge label={scenario.verdict} tone={scenario.tone} />
                    <code className={styles.outcomeCode}>{scenario.httpStatus}</code>
                  </div>
                </div>
                <div className={styles.outcomeCell}>
                  <span className={styles.outcomeKey}>Upstream disposition</span>
                  <span className={styles.outcomeVal}>
                    {scenario.upstreamOutcome === 'blocked_before_upstream' && (
                      <XCircle size={13} strokeWidth={1.6} className={styles.iconBlock} aria-hidden="true" />
                    )}
                    <span>{scenario.upstreamLabel}</span>
                  </span>
                </div>
                <div className={styles.outcomeCell}>
                  <span className={styles.outcomeKey}>Evidence record (example)</span>
                  <div className={styles.outcomeVal}>
                    <code className={styles.outcomeCode}>outcome: {scenario.evidenceOutcome}</code>
                    {scenario.evidenceReasonCode !== '(none)' &&
                      scenario.evidenceReasonCode !== scenario.evidenceOutcome && (
                        <code className={styles.outcomeCode}>({scenario.evidenceReasonCode})</code>
                      )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </SectionShell>
  );
}
