import { useState } from 'react';
import {
  Activity,
  ArrowLeft,
  Compass,
  FileCode2,
  LayoutDashboard,
  Lock,
  Menu,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { CONSOLE_EVENTS } from '../../data/consoleData';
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

const NAV_GROUPS: readonly {
  readonly label: string;
  readonly items: readonly {
    readonly id: ConsoleViewId;
    readonly label: string;
    readonly count?: string;
    readonly icon: typeof LayoutDashboard;
  }[];
}[] = [
  {
    label: 'Monitor',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'events', label: 'Security events', count: String(CONSOLE_EVENTS.length), icon: ShieldAlert },
      { id: 'agents', label: 'Agent activity', count: '4', icon: Activity },
    ],
  },
  {
    label: 'Enforce & Verify',
    items: [
      { id: 'policies', label: 'Policy decisions', icon: Lock },
      { id: 'evidence', label: 'Audit evidence', count: 'v2', icon: ShieldCheck },
      { id: 'remote', label: 'Remote verification', icon: Compass },
    ],
  },
  {
    label: 'Runtime',
    items: [
      { id: 'config', label: 'Configuration', count: '7', icon: FileCode2 },
      { id: 'system', label: 'System status', count: '27', icon: Server },
    ],
  },
];

const VIEW_LABELS: Record<ConsoleViewId, string> = {
  overview: 'Overview',
  events: 'Security events',
  policies: 'Policy decisions',
  agents: 'Agent activity',
  evidence: 'Audit evidence',
  remote: 'Remote verification',
  config: 'Configuration',
  system: 'System status',
};

export function ConsoleApp({
  initialView = 'overview',
  initialEventId,
  onExitConsole,
  onOpenCommand,
}: ConsoleAppProps) {
  const [view, setView] = useState<ConsoleViewId>(initialView);
  const [eventId, setEventId] = useState<string | undefined>(initialEventId);
  const [verdictFilter, setVerdictFilter] = useState<ConsoleVerdict | undefined>(undefined);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const navigate = (
    nextView: ConsoleViewId,
    nextEventId?: string,
    nextVerdict?: ConsoleVerdict,
  ) => {
    setView(nextView);
    setEventId(nextEventId);
    setVerdictFilter(nextVerdict);
    setDrawerOpen(false);
    window.location.hash = nextView === 'overview' ? '/console' : `/console/${nextView}`;
    window.scrollTo({ top: 0 });
  };

  const renderNav = () => (
    <>
      <div className={styles.brandRow}>
        <button type="button" className={styles.brandBtn} onClick={() => navigate('overview')}>
          <WatchmanMark size={18} />
          <span className={styles.brandName}>Watchman</span>
        </button>
        <span className={styles.envBadge}>sim</span>
      </div>

      <nav className={styles.sideNav} aria-label="Console navigation">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className={styles.navGroup}>
            <span className={styles.groupLabel}>{group.label}</span>
            {group.items.map((item) => {
              const Icon = item.icon;
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  className={cn(styles.navBtn, active && styles.navBtnActive)}
                  onClick={() => navigate(item.id)}
                >
                  <span className={styles.navBtnLeft}>
                    <Icon size={14} strokeWidth={1.6} className={styles.navIcon} aria-hidden="true" />
                    <span>{item.label}</span>
                  </span>
                  {item.count && <span className={styles.navCount}>{item.count}</span>}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className={styles.sideFooter}>
        <button type="button" className={styles.backLinkBtn} onClick={onExitConsole}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <ArrowLeft size={13} strokeWidth={1.6} aria-hidden="true" />
            <span>Back to website</span>
          </span>
        </button>
        <p className={styles.sideNote}>
          Frontend-only inspection console using documented local fixtures. No live daemon attached.
        </p>
      </div>
    </>
  );

  return (
    <div className={styles.shell}>
      <aside className={styles.sidebar}>{renderNav()}</aside>

      {drawerOpen && (
        <>
          <div className={styles.drawerBackdrop} onClick={() => setDrawerOpen(false)} aria-hidden="true" />
          <aside className={styles.drawerPanel} aria-label="Mobile console navigation">
            <div style={{ display: 'flex', justifyContent: 'flex-end', padding: 'var(--space-xs)' }}>
              <button
                type="button"
                className={styles.mobileMenuBtn}
                style={{ display: 'inline-flex' }}
                aria-label="Close console menu"
                onClick={() => setDrawerOpen(false)}
              >
                <X size={16} aria-hidden="true" />
              </button>
            </div>
            {renderNav()}
          </aside>
        </>
      )}

      <div className={styles.main}>
        <header className={styles.topBar}>
          <div className={styles.topLeft}>
            <button
              type="button"
              className={styles.mobileMenuBtn}
              aria-label="Open console menu"
              onClick={() => setDrawerOpen(true)}
            >
              <Menu size={16} aria-hidden="true" />
            </button>
            <div className={styles.crumb}>
              <span className={styles.crumbRoot}>watchman-console</span>
              <span className={styles.crumbSep}>/</span>
              <span className={styles.crumbCurrent}>{VIEW_LABELS[view]}</span>
            </div>
          </div>

          <div className={styles.topRight}>
            <span className={styles.simPill}>
              <span className={styles.simPillText}>Simulated fixture data</span>
              <span className="sr-only">Not connected to a live Watchman backend</span>
            </span>
            <button
              type="button"
              className={styles.cmdTrigger}
              onClick={onOpenCommand}
              aria-label="Open command menu (Cmd+K)"
            >
              <Search size={13} strokeWidth={1.6} aria-hidden="true" />
              <kbd className="kbd">⌘K</kbd>
            </button>
          </div>
        </header>

        <main id="main-content" className={styles.content}>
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
        </main>
      </div>
    </div>
  );
}
