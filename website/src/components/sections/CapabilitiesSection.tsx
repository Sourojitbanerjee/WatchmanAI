import { useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { Minus, Plus } from 'lucide-react';
import {
  CAPABILITY_FILTERS,
  CAPABILITY_ITEMS,
  NOT_IMPLEMENTED_NOTES,
} from '../../data/capabilities';
import type { CapabilityStatus } from '../../data/capabilities';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { SectionShell } from '../ui';
import styles from './CapabilitiesSection.module.css';

type FilterId = 'all' | CapabilityStatus;

export function CapabilitiesSection() {
  const [filter, setFilter] = useState<FilterId>('all');
  const [expandedId, setExpandedId] = useState<string>('mcp-security');
  const prefersReduced = useReducedMotion();

  const visibleItems =
    filter === 'all'
      ? CAPABILITY_ITEMS
      : CAPABILITY_ITEMS.filter((item) => item.status === filter);

  const statusClass = (status: CapabilityStatus) => {
    if (status === 'implemented') return styles.statusImplemented;
    if (status === 'partial') return styles.statusPartial;
    if (status === 'conditional') return styles.statusConditional;
    return undefined;
  };

  return (
    <SectionShell
      id="capabilities"
      headingId="capabilities-heading"
      title="Security capabilities and real limits"
      lead="Organized by the agent security problem each control addresses, distinguishing defaults, opt-in policies, heuristics, and platform constraints."
      surface="paper"
    >
      <fieldset className={styles.filterBar}>
        <legend className="sr-only">Filter capabilities by status</legend>
        {CAPABILITY_FILTERS.map((entry) => {
          const active = filter === entry.id;
          return (
            <button
              key={entry.id}
              type="button"
              aria-pressed={active}
              className={cn(styles.filterButton, active && styles.filterActive)}
              onClick={() => setFilter(entry.id)}
            >
              <span>{entry.label}</span>
              {active && (
                <m.span
                  layoutId="cap-filter-line"
                  className={styles.filterUnderline}
                  transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
                />
              )}
            </button>
          );
        })}
      </fieldset>

      <ul className={styles.ledger}>
        {visibleItems.map((item) => {
          const isOpen = expandedId === item.id;
          const panelId = `cap-panel-${item.id}`;
          return (
            <li key={item.id} className={styles.row}>
              <button
                type="button"
                className={styles.trigger}
                aria-expanded={isOpen}
                aria-controls={panelId}
                onClick={() => setExpandedId(isOpen ? '' : item.id)}
              >
                <span className={styles.domain}>{item.domain}</span>
                <span className={styles.summary}>{item.summary}</span>
                <span className={cn(styles.statusTag, statusClass(item.status))}>
                  {item.statusLabel}
                </span>
                <span className={styles.chevron} aria-hidden="true">
                  {isOpen ? (
                    <Minus size={16} strokeWidth={1.5} />
                  ) : (
                    <Plus size={16} strokeWidth={1.5} />
                  )}
                </span>
              </button>

              <AnimatePresence initial={false}>
                {isOpen && (
                  <m.div
                    id={panelId}
                    initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: -4 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
                    transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
                    className={styles.panel}
                  >
                    <ul className={styles.controlsList}>
                      {item.controls.map((line) => (
                        <li key={line} className={styles.controlItem}>
                          {line}
                        </li>
                      ))}
                    </ul>

                    <div className={styles.aside}>
                      <div className={styles.asideBlock}>
                        <span className={styles.asideLabel}>Known limitation</span>
                        <p className={styles.limitationText}>{item.limitation}</p>
                      </div>
                      <div className={styles.asideBlock}>
                        <span className={styles.asideLabel}>Packages</span>
                        <ul className={styles.pkgList}>
                          {item.packages.map((pkg) => (
                            <li key={pkg}>
                              <code className={styles.pkgCode}>{pkg}</code>
                            </li>
                          ))}
                        </ul>
                      </div>
                      <a
                        href={item.sourceUrl}
                        className={styles.sourceLink}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        {item.sourceLabel}
                      </a>
                    </div>
                  </m.div>
                )}
              </AnimatePresence>
            </li>
          );
        })}
      </ul>

      <div className={styles.exclusions}>
        <h3 className={styles.exclusionsTitle}>Not implemented in this repository</h3>
        <ul className={styles.exclusionsList}>
          {NOT_IMPLEMENTED_NOTES.map((note) => (
            <li key={note} className={styles.exclusionItem}>
              {note}
            </li>
          ))}
        </ul>
      </div>
    </SectionShell>
  );
}
