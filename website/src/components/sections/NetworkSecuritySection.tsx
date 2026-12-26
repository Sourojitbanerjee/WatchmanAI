import { useEffect, useRef, useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { ArrowUpRight } from 'lucide-react';
import {
  ALL_REGISTERED_PATHS,
  NETWORK_INVENTORY_STATS,
  NETWORK_MODES,
} from '../../data/networkPaths';
import type { NetworkModeId, NetworkModeSpec, PathClassification } from '../../data/networkPaths';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { SectionShell } from '../ui';
import { NetworkBoundaryDiagram } from './NetworkBoundaryDiagram';
import styles from './NetworkSecuritySection.module.css';

const DEFAULT_MODE = NETWORK_MODES[0] as NetworkModeSpec;
type RegistryFilter = 'exceptions' | 'all' | PathClassification;

function classBadgeText(c: PathClassification): string {
  switch (c) {
    case 'FULLY_ENFORCED':
      return 'ENFORCED';
    case 'PARTIALLY_ENFORCED':
      return 'PARTIAL';
    case 'UNPROTECTED':
      return 'UNPROTECTED';
    case 'UNSUPPORTED':
      return 'UNSUPPORTED';
  }
}

export function NetworkSecuritySection() {
  const [modeId, setModeId] = useState<NetworkModeId>(DEFAULT_MODE.id);
  const [registryFilter, setRegistryFilter] = useState<RegistryFilter>('exceptions');
  const scopeRef = useRef<HTMLDivElement>(null);
  const distBarRef = useRef<HTMLFieldSetElement>(null);
  const prefersReduced = useReducedMotion();

  const activeMode = NETWORK_MODES.find((item) => item.id === modeId) ?? DEFAULT_MODE;

  const filteredPaths = ALL_REGISTERED_PATHS.filter((p) => {
    if (registryFilter === 'all') return true;
    if (registryFilter === 'exceptions') return p.classification !== 'FULLY_ENFORCED';
    return p.classification === registryFilter;
  });

  useEffect(() => {
    if (prefersReducedMotion()) return;
    const scope = scopeRef.current;
    if (!scope) return;

    const ctx = gsap.context(() => {
      const kpiNodes = scope.querySelectorAll<HTMLElement>('[data-kpi-target]');
      kpiNodes.forEach((node) => {
        const target = Number(node.dataset.kpiTarget ?? '0');
        const counter = { value: 0 };
        gsap.to(counter, {
          value: target,
          duration: 0.72,
          ease: 'power3.out',
          snap: { value: 1 },
          scrollTrigger: {
            trigger: node,
            start: 'top 96%',
            once: true,
          },
          onUpdate: () => {
            node.textContent = String(Math.round(counter.value));
          },
        });
      });

      const barEl = distBarRef.current;
      if (barEl) {
        gsap.fromTo(
          barEl,
          { scaleX: 0 },
          {
            scaleX: 1,
            duration: 0.68,
            ease: 'power3.out',
            clearProps: 'transform',
            scrollTrigger: {
              trigger: barEl,
              start: 'top 96%',
              once: true,
            },
          },
        );
      }
    }, scope);

    return () => ctx.revert();
  }, []);

  const isKpiScoped = registryFilter !== 'all' && registryFilter !== 'exceptions';

  return (
    <SectionShell
      id="network"
      headingId="network-heading"
      eyebrow="Egress coverage"
      title="Every network path,"
      mutedTitle="mapped end to end."
      lead="Watchman verifies destinations and pins concrete IP addresses before dialing. Traffic that bypasses the proxy stays outside this boundary."
      surface="paper"
      ruleTop
      showSeam
    >
      <div ref={scopeRef}>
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

        <NetworkBoundaryDiagram mode={modeId} />

        <AnimatePresence mode="sync" initial={false}>
          <m.div
            key={activeMode.id}
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0.4, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: prefersReduced ? 0 : DURATION.micro, ease: EASE_OUT }}
            className={styles.modeExplanation}
          >
            <div className={styles.modeCopy}>
              <code className={styles.scopeChip}>{activeMode.scopeHeader}</code>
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

        {/* Egress inventory — crisp stepped obsidian KPI cards + unclipped hairline table */}
        <div className={styles.inventoryBlock}>
          <div className={styles.inventoryHeader}>
            <div>
              <h3 className={styles.inventoryTitle}>All 27 registered egress paths</h3>
              <p className={styles.inventorySub}>
                Sourced directly from <code>internal/egress/registry.go</code>. Select any category card or segment to filter.
              </p>
            </div>
            <a
              href="https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security/phase-8.3-completion-report.md"
              className={styles.inventoryCite}
              target="_blank"
              rel="noopener noreferrer"
            >
              <span>phase-8.3-completion-report.md</span>
              <ArrowUpRight size={13} strokeWidth={1.6} aria-hidden="true" />
            </a>
          </div>

          <div className={styles.statsGrid}>
            {NETWORK_INVENTORY_STATS.map((stat) => {
              const selected = registryFilter === stat.classification;
              const dimmed = isKpiScoped && !selected;
              return (
                <button
                  key={stat.classification}
                  type="button"
                  aria-pressed={selected}
                  className={cn(
                    styles.statCell,
                    stat.tone === 'allow' && styles.statRuleAllow,
                    stat.tone === 'warn' && styles.statRuleWarn,
                    stat.tone === 'block' && styles.statRuleBlock,
                    selected && styles.statCellSelected,
                    dimmed && styles.statCellDim,
                  )}
                  onClick={() =>
                    setRegistryFilter(selected ? 'exceptions' : stat.classification)
                  }
                >
                  <div className={styles.statTopRow}>
                    <span className={styles.statLabel}>{stat.label}</span>
                    {selected && <span className={styles.statActiveTag}>Filtered</span>}
                  </div>
                  <span className={styles.statValueWrap}>
                    <span className="sr-only">{stat.count}</span>
                    <span
                      aria-hidden="true"
                      data-kpi-target={stat.count}
                      className={styles.statValue}
                    >
                      {stat.count}
                    </span>
                    <span className={styles.statTotal} aria-hidden="true">/ 27</span>
                  </span>
                  <span className={styles.statDetail}>{stat.detail}</span>
                </button>
              );
            })}
          </div>

          {/* Scrubbed 27-segment proportional discrete bar */}
          <fieldset ref={distBarRef} className={styles.distBar}>
            <legend className="sr-only">Egress path classification distribution</legend>
            {NETWORK_INVENTORY_STATS.map((stat) => {
              const selected = registryFilter === stat.classification;
              const dimmed = isKpiScoped && !selected;
              return (
                <button
                  key={stat.classification}
                  type="button"
                  style={{ flexGrow: stat.count }}
                  aria-pressed={selected}
                  className={cn(
                    styles.distGroup,
                    selected && styles.distGroupSelected,
                    dimmed && styles.distGroupDim,
                  )}
                  onClick={() =>
                    setRegistryFilter(selected ? 'exceptions' : stat.classification)
                  }
                  title={`${stat.label}: ${stat.count} of 27 paths`}
                >
                  <span className="sr-only">
                    Filter {stat.label}: {stat.count} paths
                  </span>
                  {Array.from({ length: stat.count }, (_, tickIndex) => (
                    <span
                      key={tickIndex}
                      aria-hidden="true"
                      className={cn(
                        styles.distTick,
                        stat.tone === 'allow' && styles.segAllow,
                        stat.tone === 'warn' && styles.segWarn,
                        stat.tone === 'block' && styles.segBlock,
                        stat.tone === 'neutral' && styles.segNeutral,
                      )}
                    />
                  ))}
                </button>
              );
            })}
          </fieldset>

          {/* Unclipped full-height hairline registry table — zero sliced rows */}
          <div className={styles.registryWrap}>
            <div className={styles.registryToolbar}>
              <fieldset className={styles.registryFilters}>
                <legend className="sr-only">Filter egress paths table</legend>
                {(
                  [
                    { id: 'exceptions', label: 'Exceptions', count: 9 },
                    { id: 'all', label: 'All paths', count: 27 },
                    { id: 'FULLY_ENFORCED', label: 'Enforced', count: 18 },
                    { id: 'PARTIALLY_ENFORCED', label: 'Partial', count: 3 },
                    { id: 'UNPROTECTED', label: 'Unprotected', count: 3 },
                    { id: 'UNSUPPORTED', label: 'Unsupported', count: 3 },
                  ] as const
                ).map((btn) => (
                  <button
                    key={btn.id}
                    type="button"
                    aria-pressed={registryFilter === btn.id}
                    className={cn(
                      styles.regFilterBtn,
                      registryFilter === btn.id && styles.regFilterActive,
                    )}
                    onClick={() => setRegistryFilter(btn.id)}
                  >
                    <span>{btn.label}</span>
                    <span className={styles.regCount}>{btn.count}</span>
                  </button>
                ))}
              </fieldset>
            </div>

            <div className={styles.tableScroll}>
              <table className={styles.registryTable}>
                <thead>
                  <tr>
                    <th scope="col">Path ID</th>
                    <th scope="col">Transport</th>
                    <th scope="col">Status</th>
                    <th scope="col">Boundary behavior</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredPaths.map((p) => (
                    <tr key={p.id}>
                      <td className={styles.cellId}>
                        <code>{p.id}</code>
                        <span className={styles.cellName}>{p.name}</span>
                      </td>
                      <td className={styles.cellTransport}>
                        <code>{p.transport}</code>
                      </td>
                      <td>
                        <span
                          className={cn(
                            styles.classBadge,
                            p.classification === 'FULLY_ENFORCED' && styles.clsAllow,
                            p.classification === 'PARTIALLY_ENFORCED' && styles.clsWarn,
                            p.classification === 'UNPROTECTED' && styles.clsBlock,
                            p.classification === 'UNSUPPORTED' && styles.clsNeutral,
                          )}
                        >
                          {classBadgeText(p.classification)}
                        </span>
                      </td>
                      <td className={styles.cellNote}>{p.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </SectionShell>
  );
}
