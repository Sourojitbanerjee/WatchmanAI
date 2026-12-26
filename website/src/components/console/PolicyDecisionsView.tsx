import { useState } from 'react';
import { ENFORCEMENT_PRECEDENCE } from '../../data/architecture';
import { SAFETY_FLOOR_INVARIANTS, verdictTone } from '../../data/consoleData';
import type { ConsoleVerdict } from '../../data/consoleData';
import { VerdictBadge } from '../ui';
import styles from './ConsoleViews.module.css';

export function PolicyDecisionsView() {
  const [killSwitch, setKillSwitch] = useState(false);
  const [contained, setContained] = useState(false);
  const [safetyFloorHit, setSafetyFloorHit] = useState(false);
  const [enforceEnabled, setEnforceEnabled] = useState(true);
  const [ruleAction, setRuleAction] = useState<'allow' | 'warn' | 'ask' | 'block'>('block');

  const computed = ((): { verdict: ConsoleVerdict; reason: string } => {
    if (killSwitch) {
      return { verdict: 'KILL_SWITCH', reason: 'Rank 1 overrides every rule, approval, and fail_closed pause.' };
    }
    if (contained) {
      return { verdict: 'CONTAIN', reason: 'Rank 2 blocks the contained session across tracked transports.' };
    }
    if (safetyFloorHit) {
      return { verdict: 'BLOCK', reason: 'Immutable safety floor stays BLOCK even when enforce: false.' };
    }
    if (ruleAction === 'block') {
      return enforceEnabled
        ? { verdict: 'BLOCK', reason: 'Flexible rule blocks request because enforce: true.' }
        : { verdict: 'WARN', reason: 'enforce: false downgraded ordinary BLOCK rule to WARN.' };
    }
    if (ruleAction === 'ask') {
      return { verdict: 'REQUIRE_APPROVAL', reason: 'Rank 4 holds action for single-use SHA-256 bound operator grant.' };
    }
    if (ruleAction === 'warn') {
      return { verdict: 'WARN', reason: 'Rank 5 permits execution while recording warning metadata.' };
    }
    return { verdict: 'ALLOW', reason: 'Rank 6 permits inspected call under active policy.' };
  })();

  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>Policy decisions</h1>
          <p className={styles.viewSub}>
            Deterministic precedence model implemented in <code>internal/decision</code> and <code>internal/enforce</code> — simulated locally without a backend.
          </p>
        </div>
      </div>

      <div className={styles.gridAsym}>
        {/* Interactive Precedence Sandbox */}
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Deterministic precedence simulator</span>
            <span className={styles.panelMeta}>Client-side simulation</span>
          </div>
          <div className={styles.panelBody} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
            <div className={styles.toggleList}>
              <label className={styles.toggleRow}>
                <span>Global or session kill switch active</span>
                <input type="checkbox" checked={killSwitch} onChange={(e) => setKillSwitch(e.target.checked)} />
              </label>
              <label className={styles.toggleRow}>
                <span>Session currently under containment</span>
                <input type="checkbox" checked={contained} onChange={(e) => setContained(e.target.checked)} />
              </label>
              <label className={styles.toggleRow}>
                <span>Immutable safety floor matched (e.g. 169.254.169.254)</span>
                <input type="checkbox" checked={safetyFloorHit} onChange={(e) => setSafetyFloorHit(e.target.checked)} />
              </label>
              <label className={styles.toggleRow}>
                <span>Policy setting <code>enforce: true</code></span>
                <input type="checkbox" checked={enforceEnabled} onChange={(e) => setEnforceEnabled(e.target.checked)} />
              </label>
              <label className={styles.toggleRow}>
                <span>Matched YAML rule action</span>
                <select
                  className={styles.selectInput}
                  value={ruleAction}
                  onChange={(e) => setRuleAction(e.target.value as typeof ruleAction)}
                >
                  <option value="block">block</option>
                  <option value="ask">ask</option>
                  <option value="warn">warn</option>
                  <option value="allow">allow</option>
                </select>
              </label>
            </div>

            <div className={styles.resultBox} aria-live="polite">
              <span className={styles.kpiLabel}>Computed Watchman outcome</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-sm)' }}>
                <VerdictBadge
                  label={computed.verdict === 'REQUIRE_APPROVAL' ? 'APPROVAL' : computed.verdict}
                  tone={verdictTone(computed.verdict)}
                />
              </div>
              <p className={styles.noteText}>{computed.reason}</p>
            </div>
          </div>
        </div>

        {/* Precedence Ladder */}
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Strict precedence order</span>
            <span className={styles.panelMeta}>Rank 1 wins</span>
          </div>
          <div className={styles.tableWrap}>
            <table className={styles.dataTable}>
              <thead>
                <tr>
                  <th scope="col">Rank</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Behavior</th>
                </tr>
              </thead>
              <tbody>
                {ENFORCEMENT_PRECEDENCE.map((item) => (
                  <tr
                    key={item.verdict}
                    className={computed.verdict === item.verdict ? styles.rowSelected : undefined}
                  >
                    <td className={styles.monoCell}>{item.rank}</td>
                    <td>
                      <VerdictBadge
                        label={item.verdict === 'REQUIRE_APPROVAL' ? 'APPROVAL' : item.verdict}
                        tone={verdictTone(item.verdict as ConsoleVerdict)}
                      />
                    </td>
                    <td>{item.title}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Immutable Safety Floor table */}
      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <span className={styles.panelTitle}>Immutable safety floor (<code>enforce: false</code> invariants)</span>
          <span className={styles.panelMeta}>Cannot downgrade via ordinary YAML</span>
        </div>
          <div className={styles.tableWrap} data-lenis-prevent>
            <table className={styles.dataTable}>
              <thead>
                <tr>
                  <th scope="col">Protection</th>
                <th scope="col">Behavior when enforce: false</th>
                <th scope="col">Reason code</th>
              </tr>
            </thead>
            <tbody>
              {SAFETY_FLOOR_INVARIANTS.map((inv) => (
                <tr key={inv.control}>
                  <td>{inv.control}</td>
                  <td className={styles.monoCell}>{inv.whenEnforceFalse}</td>
                  <td className={styles.monoCell}>{inv.reasonCode}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
