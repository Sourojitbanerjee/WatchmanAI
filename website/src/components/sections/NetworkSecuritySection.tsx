import { useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import {
  NETWORK_INVENTORY_STATS,
  NETWORK_MODES,
  PARTIAL_PATHS,
  UNPROTECTED_AND_UNSUPPORTED_PATHS,
} from '../../data/networkPaths';
import type { NetworkModeId, NetworkModeSpec } from '../../data/networkPaths';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { Reveal, SectionShell } from '../ui';
import { NetworkBoundaryDiagram } from './NetworkBoundaryDiagram';
import styles from './NetworkSecuritySection.module.css';

const DEFAULT_MODE = NETWORK_MODES[0] as NetworkModeSpec;

export function NetworkSecuritySection() {
  const [modeId, setModeId] = useState<NetworkModeId>(DEFAULT_MODE.id);
  const prefersReduced = useReducedMotion();

  const activeMode = NETWORK_MODES.find((item) => item.id === modeId) ?? DEFAULT_MODE;

  return (
    <SectionShell
      id="network"
      headingId="network-heading"
      title="Where the network boundary holds, and where it stops"
      lead="Watchman validates mediated outbound destinations and pins resolved IPs before dialing. It does not provide operating-system-level isolation for unproxied sockets."
      surface="paper-2"
      ruleTop
      showSeam
    >
      <fieldset className={styles.modeTabs}>
        <legend className="sr-only">Network mediation view</legend>
        {NETWORK_MODES.map((mode) => {
          const isActive = mode.id === modeId;
          return (
            <button
              key={mode.id}
              type="button"
              aria-pressed={isActive}
              className={cn(styles.modeTab, isActive && styles.modeActive)}
              onClick={() => setModeId(mode.id)}
            >
              <span>{mode.label}</span>
              {isActive && (
                <m.span
                  layoutId="network-mode-line"
                  className={styles.modeLine}
                  transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
                />
              )}
            </button>
          );
        })}
      </fieldset>

      <Reveal>
        <NetworkBoundaryDiagram mode={modeId} />
      </Reveal>

      <AnimatePresence mode="wait" initial={false}>
        <m.div
          key={activeMode.id}
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
          transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
          className={styles.modeExplanation}
        >
          <div className={styles.modeCopy}>
            <h3 className={styles.modeHeadline}>{activeMode.headline}</h3>
            <p className={styles.modeSummary}>{activeMode.summary}</p>
            <p className={styles.modeNote}>{activeMode.boundaryNote}</p>
          </div>
          <ul className={styles.checkList}>
            {activeMode.activeChecks.map((check) => (
              <li key={check} className={styles.checkItem}>
                {check}
              </li>
            ))}
          </ul>
        </m.div>
      </AnimatePresence>

      <div className={styles.inventoryHeader}>
        <h3 className={styles.inventoryTitle}>
          27 registered network paths from internal/egress
        </h3>
        <a
          href="https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security/phase-8.3-completion-report.md"
          className={styles.inventoryCite}
          target="_blank"
          rel="noopener noreferrer"
        >
          phase-8.3-completion-report.md
        </a>
      </div>

      <div className={styles.statsGrid}>
        {NETWORK_INVENTORY_STATS.map((stat) => (
          <div key={stat.label} className={styles.statCell}>
            <span
              className={cn(
                styles.statValue,
                stat.tone === 'allow' && styles.statAllow,
                stat.tone === 'warn' && styles.statWarn,
                stat.tone === 'block' && styles.statBlock,
              )}
            >
              {stat.count}
            </span>
            <span className={styles.statLabel}>{stat.label}</span>
            <span className={styles.statDetail}>{stat.detail}</span>
          </div>
        ))}
      </div>

      <div className={styles.pathLedger}>
        <div>
          <h4 className={styles.pathColTitle}>Partially enforced (3 paths)</h4>
          <ul className={styles.pathList}>
            {PARTIAL_PATHS.map((path) => (
              <li key={path.id} className={styles.pathRow}>
                <div className={styles.pathHead}>
                  <code className={styles.pathId}>{path.id}</code>
                  <code className={cn(styles.pathClass, styles.pathClassWarn)}>
                    {path.classification}
                  </code>
                </div>
                <p className={styles.pathReason}>{path.reason}</p>
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h4 className={styles.pathColTitle}>Unprotected (3) and unsupported (3)</h4>
          <ul className={styles.pathList}>
            {UNPROTECTED_AND_UNSUPPORTED_PATHS.map((path) => (
              <li key={path.id} className={styles.pathRow}>
                <div className={styles.pathHead}>
                  <code className={styles.pathId}>{path.id}</code>
                  <code
                    className={cn(
                      styles.pathClass,
                      path.classification === 'UNPROTECTED' && styles.pathClassBlock,
                    )}
                  >
                    {path.classification}
                  </code>
                </div>
                <p className={styles.pathReason}>{path.reason}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </SectionShell>
  );
}
