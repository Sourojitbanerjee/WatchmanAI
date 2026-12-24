import { useCallback, useEffect, useRef, useState } from 'react';
import type { KeyboardEvent } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { ChevronLeft, ChevronRight, Play, Square } from 'lucide-react';
import {
  DEMO_SCENARIOS,
  DEMO_SOURCE_GROUPS,
  DEMO_STAGES,
} from '../../data/demoScenarios';
import type { DemoScenario, DemoStageMeta } from '../../data/demoScenarios';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { CodeBlock, SectionShell, VerdictBadge } from '../ui';
import styles from './SecurityDemoSection.module.css';

const DEFAULT_SCENARIO = DEMO_SCENARIOS[0] as DemoScenario;
const REPLAY_INTERVAL_MS = 700;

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

function upstreamBannerClass(outcome: DemoScenario['upstreamOutcome']): string | undefined {
  switch (outcome) {
    case 'forwarded':
      return styles.upstreamBannerAllow;
    case 'forwarded_warn':
      return styles.upstreamBannerWarn;
    case 'blocked_before_upstream':
    case 'response_stopped':
      return styles.upstreamBannerBlock;
    case 'held_for_approval':
      return styles.upstreamBannerApprove;
  }
}

export function SecurityDemoSection() {
  const [scenarioId, setScenarioId] = useState<string>(DEFAULT_SCENARIO.id);
  const [stageIndex, setStageIndex] = useState<number>(3);
  const [replaying, setReplaying] = useState<boolean>(false);
  const stageRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const replayTimerRef = useRef<number | null>(null);
  const prefersReduced = useReducedMotion();

  const scenario =
    DEMO_SCENARIOS.find((item) => item.id === scenarioId) ?? DEFAULT_SCENARIO;
  const activeStage = (DEMO_STAGES[stageIndex] ?? DEMO_STAGES[0]) as DemoStageMeta;

  const stopReplay = useCallback(() => {
    if (replayTimerRef.current !== null) {
      window.clearInterval(replayTimerRef.current);
      replayTimerRef.current = null;
    }
    setReplaying(false);
  }, []);

  useEffect(() => stopReplay, [stopReplay]);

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
    if (prefersReduced) {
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
    if (event.key === 'ArrowRight') {
      nextIndex = (index + 1) % DEMO_STAGES.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (index - 1 + DEMO_STAGES.length) % DEMO_STAGES.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = DEMO_STAGES.length - 1;
    }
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
      title="Walk a request through the boundary."
      lead="Pick any of seven documented examples to follow what Watchman sees, which rule fires, and what record gets written."
      surface="deep"
      ruleTop
      showSeam
    >
      <div className={styles.disclaimerBar}>
        <p className={styles.disclaimerText}>
          Example walkthrough running locally in your browser. It does not call a live Watchman server, and receipt hashes and signatures below are placeholders.
        </p>
        <a
          href={scenario.sourceUrl}
          className={styles.disclaimerLink}
          target="_blank"
          rel="noopener noreferrer"
        >
          Source: {scenario.sourceLabel}
        </a>
      </div>

      <div className={styles.bench}>
        {/* Scenario Selector Rail */}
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

        {/* Inspection Bench Workspace */}
        <div className={styles.workspace}>
          <div className={styles.workspaceTop}>
            <div className={styles.scenarioHeader}>
              <h3 className={styles.scenarioTitle}>{scenario.name}</h3>
              <code className={styles.scenarioEndpoint}>{scenario.endpoint}</code>
            </div>

            <div className={styles.controls}>
              <button
                type="button"
                className={cn(styles.ctrlButton, styles.ctrlPrimary)}
                onClick={handleReplay}
                aria-label={replaying ? 'Stop scenario replay' : 'Replay scenario stages'}
              >
                {replaying ? (
                  <>
                    <Square size={13} strokeWidth={1.5} aria-hidden="true" />
                    <span>Stop</span>
                  </>
                ) : (
                  <>
                    <Play size={13} strokeWidth={1.5} aria-hidden="true" />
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
                <ChevronLeft size={15} strokeWidth={1.5} aria-hidden="true" />
                <span>Prev</span>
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
                <span>Next</span>
                <ChevronRight size={15} strokeWidth={1.5} aria-hidden="true" />
              </button>
            </div>
          </div>

          {/* Connected 5-stage horizontal spine (scaleX progress, zero width animation) */}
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

          {/* Stage Inspector Viewport */}
          <div className={styles.stageBody}>
            <AnimatePresence mode="wait" initial={false}>
              <m.div
                key={`${scenario.id}-${activeStage.id}`}
                id={`demo-stage-panel-${activeStage.id}`}
                role="tabpanel"
                aria-labelledby={`demo-stage-tab-${activeStage.id}`}
                initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
                transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
                className={styles.stageContent}
              >
                {activeStage.id === 'action' && (
                  <>
                    <h4 className={styles.stageHeading}>Agent action</h4>
                    <p className={styles.stageProse}>{scenario.actionSummary}</p>
                    <CodeBlock
                      code={scenario.payload}
                      title={scenario.payloadTitle}
                      note={
                        scenario.payloadNote ??
                        `Transport: ${scenario.transport}. Sanitized static fixture payload (no live request sent).`
                      }
                    />
                  </>
                )}

                {activeStage.id === 'inspection' && (
                  <>
                    <h4 className={styles.stageHeading}>{scenario.inspectionTitle}</h4>
                    <p className={styles.stageProse}>{scenario.inspectionSummary}</p>
                    <div className={styles.layerBlock}>
                      <span className={styles.subLabel}>Active boundary checks</span>
                      <ul className={styles.layerList}>
                        {scenario.inspectionLayers.map((layer) => (
                          <li key={layer}>
                            <code className={styles.layerChip}>{layer}</code>
                          </li>
                        ))}
                      </ul>
                    </div>
                    <p className={styles.stageCaveat}>{scenario.inspectionCaveat}</p>
                  </>
                )}

                {activeStage.id === 'policy' && (
                  <>
                    <h4 className={styles.stageHeading}>{scenario.policyTitle}</h4>
                    <p className={styles.stageProse}>{scenario.policySummary}</p>
                    <CodeBlock
                      code={scenario.policyExcerpt}
                      title={scenario.policyConfigTitle}
                      note="Policy evaluation is deterministic and separate from detection heuristics."
                    />
                  </>
                )}

                {activeStage.id === 'decision' && (
                  <>
                    <div className={styles.decisionTop}>
                      <VerdictBadge label={scenario.verdict} tone={scenario.tone} />
                      <code className={styles.httpCode}>{scenario.httpStatus}</code>
                    </div>

                    <div
                      className={cn(
                        styles.upstreamBanner,
                        upstreamBannerClass(scenario.upstreamOutcome),
                      )}
                    >
                      <span className={styles.upstreamTitle}>
                        Upstream: {scenario.upstreamLabel}
                      </span>
                      <p className={styles.upstreamDesc}>{scenario.upstreamDetail}</p>
                    </div>

                    <table className={styles.headerTable}>
                      <tbody>
                        {scenario.headers.map((h) => (
                          <tr key={h.name}>
                            <td className={styles.headerName}>{h.name}</td>
                            <td className={styles.headerValue}>{h.value}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>

                    <CodeBlock
                      code={scenario.responseBody}
                      title={scenario.responseBodyTitle}
                      note="Static representation of documented local fixture behavior."
                    />
                  </>
                )}

                {activeStage.id === 'evidence' && (
                  <>
                    <h4 className={styles.stageHeading}>Representative receipt shape</h4>
                    <p className={styles.stageProse}>{scenario.evidenceSummary}</p>
                    <CodeBlock
                      code={scenario.evidenceRecord}
                      title="Illustrative receipt (v1)"
                      note="Placeholder digests and signatures only; not cryptographic proof. Run the command below for real Ed25519 evidence."
                    />
                    <div className={styles.reproduceRow}>
                      <span className={styles.subLabel}>Run locally against real Watchman binary</span>
                      <CodeBlock
                        code={scenario.reproduceCmd}
                        title="Local reproduction command"
                      />
                    </div>
                  </>
                )}
              </m.div>
            </AnimatePresence>
          </div>

          {/* Persistent outcome summary strip */}
          <div className={styles.outcomeStrip} aria-live="polite">
            <div className={styles.outcomeCell}>
              <span className={styles.outcomeKey}>Decision</span>
              <div className={styles.outcomeVal}>
                <VerdictBadge label={scenario.verdict} tone={scenario.tone} />
                <code className={styles.outcomeCode}>{scenario.httpStatus}</code>
              </div>
            </div>
            <div className={styles.outcomeCell}>
              <span className={styles.outcomeKey}>What happened upstream</span>
              <span className={styles.outcomeVal}>{scenario.upstreamLabel}</span>
            </div>
            <div className={styles.outcomeCell}>
              <span className={styles.outcomeKey}>Recorded outcome (example)</span>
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
    </SectionShell>
  );
}
