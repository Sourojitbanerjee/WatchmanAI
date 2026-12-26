import { useState } from 'react';
import { SIMULATED_SESSIONS } from '../../data/consoleData';
import { cn } from '../../lib/cn';
import { VerdictBadge } from '../ui';
import styles from './ConsoleViews.module.css';

type SessionControlState = 'active' | 'contained' | 'killed';

export function AgentActivityView() {
  const [states, setStates] = useState<Record<string, SessionControlState>>({
    'sess-demo-mcp': 'active',
    'sess-demo-sse': 'active',
    'sess-connect-opaque': 'active',
    'sess-stdio-denied': 'active',
  });

  const setAllKilled = () => {
    setStates({
      'sess-demo-mcp': 'killed',
      'sess-demo-sse': 'killed',
      'sess-connect-opaque': 'killed',
      'sess-stdio-denied': 'killed',
    });
  };

  const resetAll = () => {
    setStates({
      'sess-demo-mcp': 'active',
      'sess-demo-sse': 'active',
      'sess-connect-opaque': 'active',
      'sess-stdio-denied': 'active',
    });
  };

  const activeCount = Object.values(states).filter((s) => s === 'active').length;
  const killedCount = Object.values(states).filter((s) => s === 'killed').length;

  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>Agent activity & containment</h1>
          <p className={styles.viewSub}>
            Simulated <code>ConnRegistry</code> stream slots illustrating kill-switch teardown (<code>stream_cancelled</code>, <code>partial_forwarded</code>) and <code>sandbox.network_mode</code>.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 'var(--space-xs)' }}>
          <button type="button" className={cn(styles.ctrlBtn, styles.ctrlBtnDanger)} onClick={setAllKilled}>
            Simulate global KILL_SWITCH
          </button>
          <button type="button" className={styles.ctrlBtn} onClick={resetAll}>
            Reset sessions
          </button>
        </div>
      </div>

      <div className={styles.simBanner} role="note">
        <span>
          <strong>Simulation only:</strong> Toggling Contain or Kill updates browser state to illustrate Watchman’s Admin API semantics (<code>/api/v1/killswitch</code>, <code>/api/v1/containment</code>). No real processes or sockets are modified.
        </span>
      </div>

      <div className={styles.kpiGrid}>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Tracked slots (simulated)</span>
          <span className={styles.kpiValue}>{SIMULATED_SESSIONS.length}</span>
          <span className={styles.kpiMeta}>SSE · WS · CONNECT · MCP</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Active</span>
          <span className={styles.kpiValue}>{activeCount}</span>
          <span className={styles.kpiMeta}>Currently forwarding</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Terminated</span>
          <span className={styles.kpiValue}>{killedCount}</span>
          <span className={styles.kpiMeta}>stream_cancelled recorded</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Default network_mode</span>
          <span className={styles.kpiValue}>inherit</span>
          <span className={styles.kpiMeta}>Opt-in deny: Seatbelt / CLONE_NEWNET</span>
        </div>
      </div>

        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Simulated session & ConnRegistry table</span>
            <span className={styles.panelMeta}>Phase 16 T-08 model</span>
          </div>
          <div className={styles.tableWrap} data-lenis-prevent>
          <table className={styles.dataTable}>
            <thead>
              <tr>
                <th scope="col">Session / Agent</th>
                <th scope="col">Stream / Listener</th>
                <th scope="col">network_mode</th>
                <th scope="col">inspection_scope</th>
                <th scope="col">State</th>
                <th scope="col">Simulated action</th>
              </tr>
            </thead>
            <tbody>
              {SIMULATED_SESSIONS.map((s) => {
                const st = states[s.id] ?? 'active';
                return (
                  <tr key={s.id}>
                    <td>
                      <div className={styles.monoCell}>{s.agentId}</div>
                      <div className={styles.noteText}>{s.sourceNote}</div>
                    </td>
                    <td>
                      <div className={styles.monoCell}>{s.streamKind}</div>
                      <div className={styles.noteText}>{s.listener}</div>
                    </td>
                    <td>
                      <span
                        className={cn(
                          styles.badgeText,
                          s.networkMode === 'deny' ? styles.badgeAllow : styles.badgeWarn,
                        )}
                      >
                        {s.networkMode}
                      </span>
                    </td>
                    <td className={styles.monoCell}>{s.inspectionScope}</td>
                    <td>
                      {st === 'active' ? (
                        <VerdictBadge label="ALLOW" tone="allow" />
                      ) : st === 'contained' ? (
                        <VerdictBadge label="CONTAIN" tone="contain" />
                      ) : (
                        <VerdictBadge label="KILL_SWITCH" tone="killswitch" />
                      )}
                    </td>
                    <td aria-label={`Controls for ${s.agentId}`}>
                      <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          aria-label={st === 'contained' ? `Release ${s.agentId}` : `Contain ${s.agentId}`}
                          className={cn(styles.ctrlBtn, st === 'contained' && styles.ctrlBtnWarn)}
                          onClick={() =>
                            setStates((prev) => ({
                              ...prev,
                              [s.id]: st === 'contained' ? 'active' : 'contained',
                            }))
                          }
                        >
                          {st === 'contained' ? 'Release' : 'Contain'}
                        </button>
                        <button
                          type="button"
                          aria-label={st === 'killed' ? `Restore ${s.agentId}` : `Kill ${s.agentId}`}
                          className={cn(styles.ctrlBtn, st === 'killed' && styles.ctrlBtnDanger)}
                          onClick={() =>
                            setStates((prev) => ({
                              ...prev,
                              [s.id]: st === 'killed' ? 'active' : 'killed',
                            }))
                          }
                        >
                          {st === 'killed' ? 'Restore' : 'Kill'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
