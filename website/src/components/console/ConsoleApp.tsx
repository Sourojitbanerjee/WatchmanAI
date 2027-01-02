import { useEffect, useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { ArrowLeft, Menu, Search, X } from 'lucide-react';
import type { ConsoleVerdict, ConsoleViewId } from '../../data/consoleData';
import { cn } from '../../lib/cn';
import { WatchmanMark } from '../ui';
import { AgentActivityView } from './AgentActivityView';
import { AuditEvidenceView, RemoteVerificationView } from './AuditAndRemoteViews';
import { ConsoleOverview } from './ConsoleOverview';
import { ConfigurationView, SystemStatusView } from './ConfigAndSystemViews';
import { PolicyDecisionsView } from './PolicyDecisionsView';
import { SecurityEventsView } from './SecurityEventsView';
import styles from './ConsoleApp.module.css';

interface ConsoleAppProps {
  initialView?: ConsoleViewId | undefined;
  initialEventId?: string | undefined;
  onExitConsole: () => void;
  onOpenCommand: () => void;
}

const CONSOLE_TABS: readonly { readonly id: ConsoleViewId; readonly label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'events', label: 'Events' },
  { id: 'policies', label: 'Policies' },
  { id: 'agents', label: 'Agents' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'remote', label: 'Remote' },
  { id: 'config', label: 'Config' },
  { id: 'system', label: 'System' },
];

export function ConsoleApp({
  initialView = 'overview',
  initialEventId,
  onExitConsole,
  onOpenCommand,
}: ConsoleAppProps) {
  const [view, setView] = useState<ConsoleViewId>(initialView);
  const [eventId, setEventId] = useState<string | undefined>(initialEventId);
  const [verdictFilter, setVerdictFilter] = useState<ConsoleVerdict | undefined>(undefined);
  const [hoveredId, setHoveredId] = useState<ConsoleViewId | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [menuOpen]);

  const navigate = (
    nextView: ConsoleViewId,
    nextEventId?: string,
    nextVerdict?: ConsoleVerdict,
  ) => {
    setView(nextView);
    setEventId(nextEventId);
    setVerdictFilter(nextVerdict);
    setMenuOpen(false);
    window.location.hash = nextView === 'overview' ? '/console' : `/console/${nextView}`;
    window.scrollTo({ top: 0 });
  };

  const indicatorId = hoveredId ?? view;

  return (
    <div className={styles.shell}>
      <div className={styles.ambient} aria-hidden="true">
        <div className={styles.ambientKey} />
        <div className={styles.ambientRim} />
        <div className={styles.ambientFill} />
        <div className={styles.ambientDither} />
      </div>

      <AnimatePresence>
        {menuOpen && (
          <m.button
            key="console-scrim"
            type="button"
            className={styles.mobScrim}
            aria-label="Close console menu"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.18 }}
            onClick={() => setMenuOpen(false)}
          />
        )}
      </AnimatePresence>

      {/* Floating centered liquid-glass top navigation pill — zero side menu */}
      <header className={styles.navWrap}>
        <nav
          className={cn(styles.nav, menuOpen && styles.navOpen)}
          aria-label="Console navigation"
        >
          <div className={styles.navBar}>
            <button
              type="button"
              className={styles.brandBtn}
              aria-label="WatchmanAI console overview"
              onClick={() => navigate('overview')}
            >
              <WatchmanMark size={24} tone="dark" />
              <span className={styles.brandName}>WatchmanAI</span>
            </button>

            <ul className={styles.navLinks}>
              {CONSOLE_TABS.map((tab) => {
                const isActive = view === tab.id;
                const isHighlighted = indicatorId === tab.id;
                return (
                  <li key={tab.id}>
                    <button
                      type="button"
                      aria-current={isActive ? 'page' : undefined}
                      className={cn(styles.navTab, isActive && styles.navTabActive)}
                      onMouseEnter={() => setHoveredId(tab.id)}
                      onMouseLeave={() => setHoveredId((prev) => (prev === tab.id ? null : prev))}
                      onFocus={() => setHoveredId(tab.id)}
                      onBlur={() => setHoveredId((prev) => (prev === tab.id ? null : prev))}
                      onClick={() => navigate(tab.id)}
                    >
                      {isHighlighted && (
                        <m.span
                          layoutId="console-top-morph-pill"
                          className={styles.navPill}
                          aria-hidden="true"
                          transition={{ type: 'spring', stiffness: 460, damping: 36, mass: 0.6 }}
                        />
                      )}
                      <span className={styles.navLabel}>{tab.label}</span>
                    </button>
                  </li>
                );
              })}
            </ul>

            <div className={styles.navRight}>
              <button
                type="button"
                className={styles.searchBtn}
                onClick={onOpenCommand}
                aria-label="Search console"
              >
                <Search size={14} strokeWidth={1.6} aria-hidden="true" />
                <span>Search</span>
              </button>
              <button
                type="button"
                className={styles.exitBtn}
                onClick={onExitConsole}
              >
                <ArrowLeft size={14} strokeWidth={1.7} aria-hidden="true" />
                <span>Site</span>
              </button>
            </div>

            <button
              type="button"
              className={styles.mobileMenuBtn}
              aria-expanded={menuOpen}
              aria-controls="console-morph-panel"
              aria-label={menuOpen ? 'Close navigation' : 'Open navigation'}
              onClick={() => setMenuOpen((p) => !p)}
            >
              <span className={cn(styles.mobIcon, menuOpen && styles.mobIconOpen)} aria-hidden="true">
                {menuOpen ? <X size={16} strokeWidth={1.8} /> : <Menu size={16} strokeWidth={1.8} />}
              </span>
            </button>
          </div>

          <AnimatePresence initial={false}>
            {menuOpen && (
              <m.div
                id="console-morph-panel"
                className={styles.mobPanel}
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: 'auto' }}
                exit={{ opacity: 0, height: 0 }}
                transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
              >
                <div className={styles.mobInner}>
                  {CONSOLE_TABS.map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      className={cn(styles.mobLink, view === tab.id && styles.mobLinkActive)}
                      onClick={() => navigate(tab.id)}
                    >
                      {tab.label}
                    </button>
                  ))}
                  <div className={styles.mobActions}>
                    <button
                      type="button"
                      className={styles.searchBtn}
                      onClick={() => {
                        setMenuOpen(false);
                        onOpenCommand();
                      }}
                    >
                      <Search size={14} strokeWidth={1.6} aria-hidden="true" />
                      <span>Search</span>
                    </button>
                    <button type="button" className={styles.exitBtn} onClick={onExitConsole}>
                      <ArrowLeft size={14} strokeWidth={1.7} aria-hidden="true" />
                      <span>Back to site</span>
                    </button>
                  </div>
                </div>
              </m.div>
            )}
          </AnimatePresence>
        </nav>
      </header>

      <main id="main-content" className={styles.content}>
        <m.div
          key={view}
          className={styles.viewStage}
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: prefersReduced ? 0 : 0.24, ease: [0.22, 1, 0.36, 1] }}
        >
          {view === 'overview' && <ConsoleOverview onNavigate={navigate} />}
          {view === 'events' && (
            <SecurityEventsView
              key={`${eventId ?? 'none'}-${verdictFilter ?? 'ALL'}`}
              initialEventId={eventId}
              initialVerdict={verdictFilter}
            />
          )}
          {view === 'policies' && <PolicyDecisionsView />}
          {view === 'agents' && <AgentActivityView />}
          {view === 'evidence' && <AuditEvidenceView />}
          {view === 'remote' && <RemoteVerificationView />}
          {view === 'config' && <ConfigurationView />}
          {view === 'system' && <SystemStatusView />}
        </m.div>
      </main>

      <footer className={styles.consoleFoot}>
        <span>WatchmanAI v0.2.0 · Receipt schema v2</span>
        <span>Sample fixture workspace · no live daemon connected</span>
      </footer>
    </div>
  );
}
