import { useEffect, useRef, useState } from 'react';
import { ArrowRight, Lock } from 'lucide-react';
import {
  CONSOLE_EVENTS,
  PLATFORM_CAPABILITIES,
  verdictTone,
} from '../../data/consoleData';
import type { ConsoleEventRow, ConsoleVerdict, ConsoleViewId } from '../../data/consoleData';
import { ALL_REGISTERED_PATHS, NETWORK_INVENTORY_STATS } from '../../data/networkPaths';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { SlidingNumber, VerdictBadge } from '../ui';
import styles from './ConsoleViews.module.css';

interface ConsoleOverviewProps {
  onNavigate: (view: ConsoleViewId, eventId?: string, verdictFilter?: ConsoleVerdict) => void;
}

const VERDICT_MATRIX: readonly {
  readonly verdict: ConsoleVerdict;
  readonly displayLabel: string;
  readonly rank: string;
  readonly role: string;
  readonly dot: 'solid' | 'ring' | 'muted' | 'hollow';
}[] = [
  { verdict: 'KILL_SWITCH', displayLabel: 'KILL_SWITCH', rank: 'R1', role: 'Emergency stop', dot: 'solid' },
  { verdict: 'CONTAIN', displayLabel: 'CONTAIN', rank: 'R2', role: 'Session isolate', dot: 'ring' },
  { verdict: 'BLOCK', displayLabel: 'BLOCK', rank: 'R3', role: 'Deny action', dot: 'solid' },
  { verdict: 'REQUIRE_APPROVAL', displayLabel: 'APPROVAL', rank: 'R4', role: 'Operator grant', dot: 'ring' },
  { verdict: 'WARN', displayLabel: 'WARN', rank: 'R5', role: 'Permit + log', dot: 'muted' },
  { verdict: 'ALLOW', displayLabel: 'ALLOW', rank: 'R6', role: 'Permit call', dot: 'hollow' },
];

function shortVerdict(v: ConsoleVerdict): string {
  return v === 'REQUIRE_APPROVAL' ? 'APPROVAL' : v;
}

function yForVerdict(v: ConsoleVerdict): number {
  switch (v) {
    case 'KILL_SWITCH':
      return 28;
    case 'CONTAIN':
      return 52;
    case 'BLOCK':
      return 76;
    case 'REQUIRE_APPROVAL':
      return 100;
    case 'WARN':
      return 124;
    case 'ALLOW':
      return 148;
  }
}

function xForSeq(index: number): number {
  return 68 + index * 72;
}

export function ConsoleOverview({ onNavigate }: ConsoleOverviewProps) {
  const [hoveredEv, setHoveredEv] = useState<ConsoleEventRow | null>(null);
  const chartRef = useRef<SVGSVGElement>(null);

  const countByVerdict = (v: ConsoleVerdict) =>
    CONSOLE_EVENTS.filter((ev) => ev.verdict === v).length;

  const focusedEvent = hoveredEv ?? CONSOLE_EVENTS[CONSOLE_EVENTS.length - 1] ?? CONSOLE_EVENTS[0];

  const pathD = CONSOLE_EVENTS.map((ev, i) => {
    const x = xForSeq(i);
    const y = yForVerdict(ev.verdict);
    return `${i === 0 ? 'M' : 'L'} ${x} ${y}`;
  }).join(' ');

  const areaD = `${pathD} L ${xForSeq(CONSOLE_EVENTS.length - 1)} 168 L ${xForSeq(0)} 168 Z`;

  useEffect(() => {
    const svg = chartRef.current;
    if (!svg || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      const traceLine = svg.querySelector('[data-trace-line]');
      const nodes = svg.querySelectorAll('[data-trace-node]');
      if (traceLine) {
        gsap.fromTo(
          traceLine,
          { drawSVG: '0%' },
          { drawSVG: '100%', duration: 0.9, ease: 'power3.out' },
        );
      }
      if (nodes.length > 0) {
        gsap.from(nodes, {
          scale: 0.6,
          opacity: 0,
          transformOrigin: 'center center',
          duration: 0.36,
          stagger: 0.04,
          delay: 0.12,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
        });
      }
    }, svg);

    return () => ctx.revert();
  }, []);

  const enforcedCount = ALL_REGISTERED_PATHS.filter(
    (p) => p.classification === 'FULLY_ENFORCED',
  ).length;
  const exceptionCount = ALL_REGISTERED_PATHS.length - enforcedCount;

  return (
    <>
      <header className={styles.viewHeader}>
        <div className={styles.headerText}>
          <h1 className={styles.viewTitle}>Security boundary</h1>
          <p className={styles.viewSub}>
            7 repository fixtures, 2 modelled lifecycle states, <code>internal/egress/registry.go</code>, and receipt schema v2
          </p>
        </div>
        <div className={styles.headerActions}>
          <button
            type="button"
            className={styles.ctrlBtn}
            onClick={() => onNavigate('policies')}
          >
            <Lock size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>Simulate policy</span>
          </button>
          <button
            type="button"
            className={styles.primaryBtn}
            onClick={() => onNavigate('events')}
          >
            <span>Open event ledger</span>
            <ArrowRight size={14} strokeWidth={1.8} aria-hidden="true" />
          </button>
        </div>
      </header>

      {/* Monochrome frosted KPI cards */}
      <section aria-label="Boundary metrics" className={styles.kpiGrid}>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Registered egress paths</span>
          <span className={styles.kpiValue}>
            <SlidingNumber value={ALL_REGISTERED_PATHS.length} />
          </span>
          <span className={styles.kpiMeta}>internal/egress/registry.go</span>
        </div>

        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Fully enforced paths</span>
          <span className={styles.kpiValue}>
            <SlidingNumber value={enforcedCount} />
          </span>
          <span className={styles.kpiMeta}>{exceptionCount} exceptions tracked</span>
        </div>

        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Scenarios loaded</span>
          <span className={styles.kpiValue}>7 + 2</span>
          <span className={styles.kpiMeta}>7 documented · 2 modelled</span>
        </div>

        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Receipt schema</span>
          <span className={styles.kpiValue}>v2</span>
          <span className={styles.kpiMeta}>Ed25519 + SLH-DSA · Merkle</span>
        </div>
      </section>

      {/* Minimal 6-state enforcement matrix */}
      <section className={styles.panel} aria-labelledby="matrix-heading">
        <div className={styles.panelHead}>
          <h2 id="matrix-heading" className={styles.panelTitle}>
            Enforcement states
          </h2>
          <span className={styles.panelMeta}>Select a state to filter events</span>
        </div>
        <div className={styles.panelBody}>
          <div className={styles.stateGrid}>
            {VERDICT_MATRIX.map((item) => {
              const count = countByVerdict(item.verdict);
              return (
                <button
                  key={item.verdict}
                  type="button"
                  className={styles.stateTile}
                  onClick={() => onNavigate('events', undefined, item.verdict)}
                >
                  <div className={styles.stateHeaderRow}>
                    <span className={styles.stateRank}>{item.rank}</span>
                    <span
                      className={cn(
                        styles.stateDot,
                        item.dot === 'solid' && styles.dotSolid,
                        item.dot === 'ring' && styles.dotRing,
                        item.dot === 'muted' && styles.dotMuted,
                        item.dot === 'hollow' && styles.dotHollow,
                      )}
                      aria-hidden="true"
                    />
                  </div>
                  <div className={styles.stateCountRow}>
                    <SlidingNumber value={count} className={styles.stateCount} />
                    <span className={styles.stateUnit}>
                      {count === 1 ? 'event' : 'events'}
                    </span>
                  </div>
                  <span className={styles.stateName}>{item.displayLabel}</span>
                  <span className={styles.stateRole}>{item.role}</span>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Precedence plot + monochrome egress bar */}
      <div className={styles.gridAsym}>
        <section className={styles.panel} aria-labelledby="ribbon-heading">
          <div className={styles.panelHead}>
            <div className={styles.panelHeadStack}>
              <h2 id="ribbon-heading" className={styles.panelTitle}>
                Evaluation precedence
              </h2>
              <span className={styles.panelSub}>
                Higher tracks indicate stricter priority (R1 overrides R2–R6)
              </span>
            </div>
            <span className={styles.panelMeta}>Seq 01–09</span>
          </div>

          <div className={styles.chartStage}>
            <svg
              ref={chartRef}
              className={styles.timelineSvg}
              viewBox="0 0 692 188"
              role="img"
              aria-label="Precedence plot of fixture scenarios 01 through 09 across enforcement ranks R1 through R6"
            >
              <defs>
                <linearGradient id="wm-trace-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="rgba(245, 245, 245, 0.14)" />
                  <stop offset="100%" stopColor="rgba(245, 245, 245, 0)" />
                </linearGradient>
              </defs>

              {(
                [
                  { label: 'R1', y: 28 },
                  { label: 'R2', y: 52 },
                  { label: 'R3', y: 76 },
                  { label: 'R4', y: 100 },
                  { label: 'R5', y: 124 },
                  { label: 'R6', y: 148 },
                ] as const
              ).map((row) => (
                <g key={row.label}>
                  <line
                    x1="44"
                    y1={row.y}
                    x2="668"
                    y2={row.y}
                    stroke="rgba(255, 255, 255, 0.065)"
                    strokeWidth="1"
                    strokeDasharray={row.label === 'R1' || row.label === 'R6' ? undefined : '2 5'}
                  />
                  <text
                    x="14"
                    y={row.y + 4}
                    fill="#737373"
                    fontFamily="var(--font-code)"
                    fontSize="12"
                  >
                    {row.label}
                  </text>
                </g>
              ))}

              <path d={areaD} fill="url(#wm-trace-fill)" />

              <path
                data-trace-line=""
                d={pathD}
                fill="none"
                stroke="#f5f5f5"
                strokeWidth="1.75"
                strokeLinejoin="round"
                strokeLinecap="round"
              />

              {CONSOLE_EVENTS.map((ev, i) => {
                const x = xForSeq(i);
                const y = yForVerdict(ev.verdict);
                const isFocused = focusedEvent?.id === ev.id;
                return (
                  <g
                    key={ev.id}
                    data-trace-node=""
                    className={styles.chartNode}
                    onMouseEnter={() => setHoveredEv(ev)}
                    onClick={() => onNavigate('events', ev.id)}
                  >
                    <rect x={x - 32} y="16" width="64" height="168" fill="transparent" />
                    {isFocused && (
                      <line
                        x1={x}
                        y1="16"
                        x2={x}
                        y2="168"
                        stroke="rgba(245, 245, 245, 0.32)"
                        strokeWidth="1"
                        strokeDasharray="2 4"
                      />
                    )}
                    <circle
                      cx={x}
                      cy={y}
                      r={isFocused ? 10 : 0}
                      fill="rgba(245, 245, 245, 0.14)"
                    />
                    <circle
                      cx={x}
                      cy={y}
                      r={isFocused ? 5 : 4}
                      fill={isFocused ? '#f5f5f5' : '#000000'}
                      stroke="#f5f5f5"
                      strokeWidth="1.5"
                    />
                    <text
                      x={x}
                      y="182"
                      textAnchor="middle"
                      fill={isFocused ? '#f5f5f5' : '#737373'}
                      fontFamily="var(--font-code)"
                      fontSize="12"
                    >
                      0{ev.seq}
                    </text>
                  </g>
                );
              })}
            </svg>

            {focusedEvent && (
              <button
                type="button"
                className={styles.chartReadout}
                onClick={() => onNavigate('events', focusedEvent.id)}
              >
                <div className={styles.readoutLeft}>
                  <span className={styles.readoutSeq}>0{focusedEvent.seq}</span>
                  <VerdictBadge
                    label={shortVerdict(focusedEvent.verdict)}
                    tone={verdictTone(focusedEvent.verdict)}
                  />
                  <code className={styles.readoutOp}>{focusedEvent.operation}</code>
                  <span className={styles.readoutReason}>{focusedEvent.reasonCode}</span>
                </div>
                <span className={styles.readoutAction}>
                  Inspect <ArrowRight size={12} strokeWidth={1.7} aria-hidden="true" />
                </span>
              </button>
            )}
          </div>
        </section>

        <section className={styles.panel} aria-labelledby="egress-heading">
          <div className={styles.panelHead}>
            <div className={styles.panelHeadStack}>
              <h2 id="egress-heading" className={styles.panelTitle}>
                Egress coverage
              </h2>
              <span className={styles.panelSub}>27 registered paths</span>
            </div>
            <button
              type="button"
              className={styles.textLinkBtn}
              onClick={() => onNavigate('system')}
            >
              Registry
              <ArrowRight size={12} strokeWidth={1.7} aria-hidden="true" />
            </button>
          </div>
          <div className={styles.panelBody}>
            <div className={styles.coverageSummary}>
              <span className={styles.coverageBig}>66.7%</span>
              <span className={styles.coverageCaption}>18 of 27 enforced</span>
            </div>

            <div className={styles.discreteBar} aria-hidden="true">
              {NETWORK_INVENTORY_STATS.flatMap((stat) =>
                Array.from({ length: stat.count }, (_, idx) => (
                  <span
                    key={`${stat.classification}-${idx}`}
                    className={cn(
                      styles.discreteCell,
                      stat.tone === 'allow' && styles.segAllow,
                      stat.tone === 'warn' && styles.segWarn,
                      stat.tone === 'block' && styles.segBlock,
                      stat.tone === 'neutral' && styles.segNeutral,
                    )}
                  />
                )),
              )}
            </div>

            <div className={styles.legendGrid}>
              {NETWORK_INVENTORY_STATS.map((s) => (
                <button
                  key={s.classification}
                  type="button"
                  className={styles.legendTile}
                  onClick={() => onNavigate('system')}
                >
                  <span
                    className={cn(
                      styles.legendDot,
                      s.tone === 'allow' && styles.segAllow,
                      s.tone === 'warn' && styles.segWarn,
                      s.tone === 'block' && styles.segBlock,
                      s.tone === 'neutral' && styles.segNeutral,
                    )}
                    aria-hidden="true"
                  />
                  <span className={styles.legendLabel}>{s.label}</span>
                  <span className={styles.legendCount}>{s.count}</span>
                </button>
              ))}
            </div>

            <p className={styles.riskNote}>
              Open boundaries: <code>R-01</code> (default <code>inherit</code> child sockets) and <code>R-02</code> (opaque HTTPS CONNECT payloads).
            </p>
          </div>
        </section>
      </div>

      {/* Bottom tables */}
      <div className={styles.gridAsym}>
        <section className={styles.panel} aria-labelledby="recent-heading">
          <div className={styles.panelHead}>
            <h2 id="recent-heading" className={styles.panelTitle}>
              Fixture evaluations
            </h2>
            <button
              type="button"
              className={styles.textLinkBtn}
              onClick={() => onNavigate('events')}
            >
              View all {CONSOLE_EVENTS.length}
              <ArrowRight size={12} strokeWidth={1.7} aria-hidden="true" />
            </button>
          </div>
          <div className={styles.tableWrap} data-lenis-prevent>
            <table className={cn(styles.dataTable, styles.compactTable)}>
              <thead>
                <tr>
                  <th scope="col">Seq</th>
                  <th scope="col">Operation</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Reason</th>
                </tr>
              </thead>
              <tbody>
                {CONSOLE_EVENTS.slice(0, 7).map((ev) => (
                  <tr
                    key={ev.id}
                    tabIndex={0}
                    className={styles.rowClickable}
                    onClick={() => onNavigate('events', ev.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onNavigate('events', ev.id);
                      }
                    }}
                  >
                    <td className={styles.seqCell}>0{ev.seq}</td>
                    <td className={styles.monoCell}>{ev.operation}</td>
                    <td>
                      <VerdictBadge label={shortVerdict(ev.verdict)} tone={ev.tone} />
                    </td>
                    <td className={styles.mutedMonoCell}>{ev.reasonCode}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className={styles.panel} aria-labelledby="platform-heading">
          <div className={styles.panelHead}>
            <h2 id="platform-heading" className={styles.panelTitle}>
              Platform isolation
            </h2>
            <button
              type="button"
              className={styles.textLinkBtn}
              onClick={() => onNavigate('system')}
            >
              Details
              <ArrowRight size={12} strokeWidth={1.7} aria-hidden="true" />
            </button>
          </div>
          <div className={styles.tableWrap} data-lenis-prevent>
            <table className={cn(styles.dataTable, styles.compactTable)}>
              <thead>
                <tr>
                  <th scope="col">OS</th>
                  <th scope="col">network_mode: deny</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {PLATFORM_CAPABILITIES.map((row) => (
                  <tr key={row.platform}>
                    <td className={styles.monoCell}>{row.platform.split(' ')[0]}</td>
                    <td className={styles.bodyCell}>{row.networkDeny}</td>
                    <td className={styles.bodyCell}>
                      <span
                        className={cn(
                          styles.statusDot,
                          styles.statusDotGap,
                          row.status === 'Verified locally' && styles.dotAllow,
                          row.status === 'Cross-compiled' && styles.dotWarn,
                          row.status === 'Limited' && styles.dotNeutral,
                        )}
                        aria-hidden="true"
                      />
                      {row.status}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </>
  );
}
