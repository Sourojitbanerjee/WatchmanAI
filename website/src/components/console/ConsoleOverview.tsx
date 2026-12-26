import {
  CONSOLE_EVENTS,
  PLATFORM_CAPABILITIES,
  verdictTone,
} from '../../data/consoleData';
import type { ConsoleVerdict, ConsoleViewId } from '../../data/consoleData';
import { NETWORK_INVENTORY_STATS } from '../../data/networkPaths';
import { cn } from '../../lib/cn';
import { VerdictBadge } from '../ui';
import styles from './ConsoleViews.module.css';

interface ConsoleOverviewProps {
  onNavigate: (view: ConsoleViewId, eventId?: string, verdictFilter?: ConsoleVerdict) => void;
}

const ALL_VERDICTS: readonly { verdict: ConsoleVerdict; role: string }[] = [
  { verdict: 'KILL_SWITCH', role: 'Rank 1 · emergency stop' },
  { verdict: 'CONTAIN', role: 'Rank 2 · session isolate' },
  { verdict: 'BLOCK', role: 'Rank 3 · deny action' },
  { verdict: 'REQUIRE_APPROVAL', role: 'Rank 4 · operator grant' },
  { verdict: 'WARN', role: 'Rank 5 · permit + log' },
  { verdict: 'ALLOW', role: 'Rank 6 · permit call' },
];

export function ConsoleOverview({ onNavigate }: ConsoleOverviewProps) {
  const countByVerdict = (v: ConsoleVerdict) =>
    CONSOLE_EVENTS.filter((ev) => ev.verdict === v).length;

  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>Security boundary overview</h1>
          <p className={styles.viewSub}>
            Repository-grounded posture derived from documented local fixtures, <code>internal/egress/registry.go</code>, and receipt schema v2.
          </p>
        </div>
        <button
          type="button"
          className={styles.ctrlBtn}
          onClick={() => onNavigate('events')}
        >
          Open event ledger
        </button>
      </div>

      <div className={styles.simBanner} role="note">
        <span>
          <strong>Simulated fixture workspace:</strong> No live Watchman daemon is connected in the browser. Counts below reflect the 7 documented repo fixtures plus 2 modelled lifecycle states (<code>CONTAIN</code>, <code>KILL_SWITCH</code>), never invented production traffic.
        </span>
      </div>

      <div className={styles.kpiGrid}>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Registered egress paths</span>
          <span className={styles.kpiValue}>27</span>
          <span className={styles.kpiMeta}>internal/egress/registry.go</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Fully enforced paths</span>
          <span className={styles.kpiValue}>18</span>
          <span className={styles.kpiMeta}>9 exceptions tracked</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Fixture scenarios loaded</span>
          <span className={styles.kpiValue}>7 + 2</span>
          <span className={styles.kpiMeta}>7 documented · 2 modelled states</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Receipt schema version</span>
          <span className={styles.kpiValue}>v2</span>
          <span className={styles.kpiMeta}>Ed25519 · legacy v1 verifiable</span>
        </div>
      </div>

      {/* 6-state interactive verdict matrix */}
      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <span className={styles.panelTitle}>Six-state enforcement verdict model</span>
          <span className={styles.panelMeta}>Click any state to filter Security Events</span>
        </div>
        <div className={styles.panelBody}>
          <div className={styles.stateGrid}>
            {ALL_VERDICTS.map((item) => (
              <button
                key={item.verdict}
                type="button"
                className={styles.stateTile}
                onClick={() => onNavigate('events', undefined, item.verdict)}
              >
                <VerdictBadge
                  label={item.verdict === 'REQUIRE_APPROVAL' ? 'APPROVAL' : item.verdict}
                  tone={verdictTone(item.verdict)}
                />
                <span className={styles.stateCount}>{countByVerdict(item.verdict)}</span>
                <span className={styles.stateRole}>{item.role}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className={styles.gridAsym}>
        {/* Fixture evaluation sequence timeline SVG */}
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Fixture evaluation ribbon (seq 01–09)</span>
            <span className={styles.panelMeta}>Simulated sequence order</span>
          </div>
          <div className={styles.panelBody}>
            <svg
              className={styles.timelineSvg}
              viewBox="0 0 664 136"
              role="img"
              aria-label="Evaluation sequence ribbon showing fixture outcomes across sequence 1 to 9"
            >
              <line x1="20" y1="68" x2="644" y2="68" stroke="var(--color-rule)" strokeWidth="1" />
              {CONSOLE_EVENTS.map((ev, i) => {
                const x = 38 + i * 73;
                const y =
                  ev.verdict === 'KILL_SWITCH' || ev.verdict === 'CONTAIN'
                    ? 24
                    : ev.verdict === 'BLOCK'
                      ? 40
                      : ev.verdict === 'REQUIRE_APPROVAL'
                        ? 56
                        : ev.verdict === 'WARN'
                          ? 76
                          : 92;
                const color =
                  ev.tone === 'allow'
                    ? 'var(--color-allow)'
                    : ev.tone === 'warn' || ev.tone === 'contain'
                      ? 'var(--color-warn)'
                      : ev.tone === 'approve'
                        ? 'var(--color-approve)'
                        : 'var(--color-block)';
                const shortTag =
                  ev.verdict === 'REQUIRE_APPROVAL'
                    ? 'ASK'
                    : ev.verdict === 'KILL_SWITCH'
                      ? 'KILL'
                      : ev.verdict === 'CONTAIN'
                        ? 'CONT.'
                        : ev.verdict;
                return (
                  <g
                    key={ev.id}
                    style={{ cursor: 'pointer' }}
                    onClick={() => onNavigate('events', ev.id)}
                  >
                    <line x1={x} y1={y} x2={x} y2="68" stroke={color} strokeWidth="1.5" opacity="0.6" />
                    <circle cx={x} cy={y} r="7" fill="var(--color-paper-void)" stroke={color} strokeWidth="2" />
                    <text
                      x={x}
                      y="114"
                      textAnchor="middle"
                      fill="var(--color-muted)"
                      fontFamily="var(--font-mono)"
                      fontSize="10"
                    >
                      0{ev.seq}
                    </text>
                    <text
                      x={x}
                      y="129"
                      textAnchor="middle"
                      fill="var(--color-ink-2)"
                      fontFamily="var(--font-mono)"
                      fontSize="9"
                    >
                      {shortTag}
                    </text>
                  </g>
                );
              })}
            </svg>
            <p className={styles.noteText}>
              Higher positions denote stricter enforcement precedence. Click any node to open its redacted payload and receipt v2 record.
            </p>
          </div>
        </div>

        {/* 27-path egress distribution */}
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Egress coverage (27 paths)</span>
            <button
              type="button"
              className={styles.filterChip}
              onClick={() => onNavigate('system')}
            >
              Inspect registry
            </button>
          </div>
          <div className={styles.panelBody}>
            <div className={styles.distBar} aria-hidden="true">
              {NETWORK_INVENTORY_STATS.map((s) => (
                <span
                  key={s.classification}
                  style={{ flexGrow: s.count }}
                  className={cn(
                    s.tone === 'allow' && styles.segAllow,
                    s.tone === 'warn' && styles.segWarn,
                    s.tone === 'block' && styles.segBlock,
                    s.tone === 'neutral' && styles.segNeutral,
                  )}
                />
              ))}
            </div>
            <div className={styles.legendRow}>
              {NETWORK_INVENTORY_STATS.map((s) => (
                <span key={s.classification} className={styles.legendItem}>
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
                  <span className="tabular-nums">
                    {s.label}: {s.count}
                  </span>
                </span>
              ))}
            </div>
            <p className={styles.noteText} style={{ marginTop: 'var(--space-md)' }}>
              Open owner risks remain tracked honestly: R-01 (default <code>inherit</code> child sockets) and R-02 (default opaque HTTPS CONNECT payloads).
            </p>
          </div>
        </div>
      </div>

      {/* Compact recent fixture events + platform capability summary */}
      <div className={styles.gridAsym}>
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Recent fixture evaluations</span>
            <span className={styles.panelMeta}>Simulated data</span>
          </div>
          <div className={styles.tableWrap}>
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
                    className={styles.rowClickable}
                    onClick={() => onNavigate('events', ev.id)}
                  >
                    <td className={styles.monoCell}>#{ev.seq}</td>
                    <td className={styles.monoCell}>{ev.operation}</td>
                    <td>
                      <VerdictBadge
                        label={ev.verdict === 'REQUIRE_APPROVAL' ? 'APPROVAL' : ev.verdict}
                        tone={ev.tone}
                      />
                    </td>
                    <td className={styles.monoCell}>{ev.reasonCode}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Platform isolation matrix</span>
            <button
              type="button"
              className={styles.filterChip}
              onClick={() => onNavigate('system')}
            >
              Details
            </button>
          </div>
          <div className={styles.tableWrap}>
            <table className={cn(styles.dataTable, styles.compactTable)}>
              <thead>
                <tr>
                  <th scope="col">OS</th>
                  <th scope="col">network_mode: deny</th>
                  <th scope="col">Validation</th>
                </tr>
              </thead>
              <tbody>
                {PLATFORM_CAPABILITIES.map((row) => (
                  <tr key={row.platform}>
                    <td className={styles.monoCell}>{row.platform.split(' ')[0]}</td>
                    <td>{row.networkDeny}</td>
                    <td>
                      <span
                        className={cn(
                          styles.badgeText,
                          row.status === 'Verified locally' && styles.badgeAllow,
                          row.status === 'Cross-compiled' && styles.badgeWarn,
                        )}
                      >
                        {row.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  );
}
