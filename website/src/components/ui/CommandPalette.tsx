import { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import {
  Activity,
  ArrowUpRight,
  BookOpen,
  Compass,
  FileCode2,
  GitBranch,
  LayoutDashboard,
  Lock,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { DOC_GROUPS, QUICK_START_COMMANDS } from '../../data/documentation';
import { DEMO_SCENARIOS } from '../../data/demoScenarios';
import { REPO_URL } from '../../data/navigation';
import type { ConsoleViewId } from '../../data/consoleData';
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import styles from './CommandPalette.module.css';

interface CommandItem {
  readonly id: string;
  readonly group: 'Console' | 'Website' | 'Fixtures' | 'Docs' | 'Actions';
  readonly title: string;
  readonly subtitle: string;
  readonly meta?: string;
  readonly keywords: string;
  readonly icon: typeof Search;
  readonly run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  mode: 'site' | 'console';
  onOpenConsole: (view?: ConsoleViewId, eventId?: string) => void;
  onOpenSite: (anchor?: string) => void;
}

export function CommandPalette(props: CommandPaletteProps) {
  const prefersReduced = useReducedMotion();

  return (
    <AnimatePresence>
      {props.open && (
        <m.div
          className={styles.backdrop}
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: prefersReduced ? 0 : DURATION.micro, ease: EASE_OUT }}
          onClick={props.onClose}
        >
          <CommandPalettePanel {...props} prefersReduced={Boolean(prefersReduced)} />
        </m.div>
      )}
    </AnimatePresence>
  );
}

function CommandPalettePanel({
  onClose,
  mode,
  onOpenConsole,
  onOpenSite,
  prefersReduced,
}: Omit<CommandPaletteProps, 'open'> & { prefersReduced: boolean }) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const { copy } = useCopyToClipboard();

  const items = useMemo<CommandItem[]>(() => {
    const closeAnd = (fn: () => void) => () => {
      onClose();
      fn();
    };

    const consoleItems: CommandItem[] = [
      { id: 'c-overview', group: 'Console', title: 'Console Overview', subtitle: 'Simulated summary, 6-state matrix & 27-path bar', meta: 'G O', keywords: 'console dashboard app overview', icon: LayoutDashboard, run: closeAnd(() => onOpenConsole('overview')) },
      { id: 'c-events', group: 'Console', title: 'Security Events', subtitle: 'Sortable fixture ledger & detail inspector', meta: 'G E', keywords: 'events logs table filter allow block warn', icon: ShieldAlert, run: closeAnd(() => onOpenConsole('events')) },
      { id: 'c-policies', group: 'Console', title: 'Policy Decisions', subtitle: 'Precedence ladder & deterministic evaluator', meta: 'G P', keywords: 'policy rules precedence simulator safety floor', icon: Lock, run: closeAnd(() => onOpenConsole('policies')) },
      { id: 'c-agents', group: 'Console', title: 'Agent Activity', subtitle: 'Sessions, ConnRegistry & kill switch simulation', meta: 'G A', keywords: 'agents sessions kill switch contain sandbox', icon: Activity, run: closeAnd(() => onOpenConsole('agents')) },
      { id: 'c-evidence', group: 'Console', title: 'Audit Evidence', subtitle: 'Receipt v2 chain tamper & correction simulator', meta: 'G V', keywords: 'evidence receipt v2 ed25519 chain flight recorder', icon: ShieldCheck, run: closeAnd(() => onOpenConsole('evidence')) },
      { id: 'c-remote', group: 'Console', title: 'Remote Verification', subtitle: '6-level assurance boundary & sinks', meta: 'G R', keywords: 'remote sink webhook syslog splunk elastic s3', icon: Compass, run: closeAnd(() => onOpenConsole('remote')) },
      { id: 'c-config', group: 'Console', title: 'Configuration Presets', subtitle: 'Inspect all 7 verbatim YAML files in configs/', meta: 'G C', keywords: 'yaml config strict balanced audit cursor claude hostile', icon: FileCode2, run: closeAnd(() => onOpenConsole('config')) },
      { id: 'c-system', group: 'Console', title: 'System Status & Egress', subtitle: 'Platform matrix & 27 registered network paths', meta: 'G S', keywords: 'status platform linux macos windows wasm egress registry', icon: Server, run: closeAnd(() => onOpenConsole('system')) },
    ];

    const siteItems: CommandItem[] = [
      { id: 's-top', group: 'Website', title: 'Hero & Boundary Preview', subtitle: 'Overview section', meta: '#top', keywords: 'home hero top website', icon: Compass, run: closeAnd(() => onOpenSite('top')) },
      { id: 's-demo', group: 'Website', title: 'Security Walkthrough', subtitle: '7-case interactive fixture bench', meta: '#demo', keywords: 'demo walkthrough mcp ssrf', icon: Terminal, run: closeAnd(() => onOpenSite('demo')) },
      { id: 's-arch', group: 'Website', title: 'Architecture Pipeline', subtitle: '6-stage SVG & ConnRegistry diagram', meta: '#architecture', keywords: 'architecture diagram bypass', icon: Compass, run: closeAnd(() => onOpenSite('architecture')) },
      { id: 's-cap', group: 'Website', title: 'Capabilities Matrix', subtitle: 'What Watchman checks & where it stops', meta: '#capabilities', keywords: 'capabilities dlp prompt injection', icon: ShieldCheck, run: closeAnd(() => onOpenSite('capabilities')) },
      { id: 's-net', group: 'Website', title: 'Network Security & 27 Paths', subtitle: 'DNS pinning, CONNECT, direct sockets', meta: '#network', keywords: 'network ssrf connect tls bypass', icon: Server, run: closeAnd(() => onOpenSite('network')) },
      { id: 's-ev', group: 'Website', title: 'Evidence Archival Band', subtitle: 'Hash chain & remote assurance levels', meta: '#evidence', keywords: 'evidence archival receipt chain', icon: ShieldCheck, run: closeAnd(() => onOpenSite('evidence')) },
      { id: 's-docs', group: 'Website', title: 'Docs & Quickstart Reader', subtitle: 'Source build commands & embedded reader', meta: '#docs', keywords: 'docs install quickstart', icon: BookOpen, run: closeAnd(() => onOpenSite('docs')) },
    ];

    const fixtureItems: CommandItem[] = DEMO_SCENARIOS.map((sc) => ({
      id: `f-${sc.id}`,
      group: 'Fixtures',
      title: sc.name,
      subtitle: `${sc.verdict} · ${sc.transport} · ${sc.endpoint}`,
      meta: 'Inspect',
      keywords: `${sc.id} ${sc.verdict} ${sc.shortTarget} ${sc.evidenceReasonCode}`,
      icon: ShieldAlert,
      run: closeAnd(() => onOpenConsole('events', sc.id)),
    }));

    const docItems: CommandItem[] = DOC_GROUPS.flatMap((g) =>
      g.links.map((l) => ({
        id: `d-${l.label}`,
        group: 'Docs' as const,
        title: l.label,
        subtitle: l.detail,
        meta: 'GitHub',
        keywords: `${l.label} ${l.detail} doc markdown`,
        icon: ArrowUpRight,
        run: closeAnd(() => {
          window.open(l.href, '_blank', 'noopener,noreferrer');
        }),
      })),
    );

    const actionItems: CommandItem[] = [
      mode === 'site'
        ? { id: 'a-switch', group: 'Actions', title: 'Open Watchman Console UI', subtitle: 'Simulated Linear/Bloomberg inspection workspace', meta: 'Enter', keywords: 'open console app workspace', icon: LayoutDashboard, run: closeAnd(() => onOpenConsole('overview')) }
        : { id: 'a-switch', group: 'Actions', title: 'Return to Website', subtitle: 'Product overview & interactive walkthrough', meta: 'Enter', keywords: 'website marketing landing home', icon: Compass, run: closeAnd(() => onOpenSite('top')) },
      { id: 'a-copy', group: 'Actions', title: 'Copy Quickstart Build Commands', subtitle: 'go build, check, test, explain, run', meta: 'Copy', keywords: 'copy cli build quickstart', icon: Terminal, run: closeAnd(() => { void copy(QUICK_START_COMMANDS); }) },
      { id: 'a-gh', group: 'Actions', title: 'Open GitHub Repository', subtitle: REPO_URL, meta: 'External', keywords: 'github repo source code', icon: GitBranch, run: closeAnd(() => { window.open(REPO_URL, '_blank', 'noopener,noreferrer'); }) },
    ];

    return [...actionItems, ...consoleItems, ...siteItems, ...fixtureItems, ...docItems];
  }, [copy, mode, onClose, onOpenConsole, onOpenSite]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 18);
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.subtitle.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q),
    );
  }, [items, query]);

  useEffect(() => {
    const t = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(t);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length ? (prev + 1) % filtered.length : 0));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((prev) =>
          filtered.length ? (prev - 1 + filtered.length) % filtered.length : 0,
        );
      } else if (e.key === 'Enter' && filtered[activeIndex]) {
        e.preventDefault();
        filtered[activeIndex]?.run();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [activeIndex, filtered, onClose]);

  const grouped = useMemo(() => {
    const map = new Map<CommandItem['group'], CommandItem[]>();
    filtered.forEach((item) => {
      const list = map.get(item.group) ?? [];
      list.push(item);
      map.set(item.group, list);
    });
    return Array.from(map.entries());
  }, [filtered]);

  return (
    <m.dialog
      open
      aria-label="Command palette"
      className={styles.dialog}
      initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: -10, scale: 0.985 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -6, scale: 0.99 }}
      transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
      onClick={(e) => e.stopPropagation()}
    >
      <div className={styles.searchRow}>
        <Search size={16} strokeWidth={1.6} className={styles.searchIcon} aria-hidden="true" />
        <input
          ref={inputRef}
          type="text"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActiveIndex(0);
          }}
          placeholder="Jump to Console view, fixture event, config preset, or doc…"
          className={styles.input}
          aria-label="Search commands"
        />
        <button type="button" className={styles.escBtn} onClick={onClose}>
          esc
        </button>
      </div>

      <div className={styles.listWrap}>
        {filtered.length === 0 ? (
          <div className={styles.empty}>No matching views, fixtures, or docs for “{query}”.</div>
        ) : (
          grouped.map(([groupName, groupItems]) => (
            <div key={groupName}>
              <div className={styles.groupLabel}>{groupName}</div>
              {groupItems.map((item) => {
                const flatIdx = filtered.indexOf(item);
                const isActive = flatIdx === activeIndex;
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={cn(styles.itemBtn, isActive && styles.itemBtnActive)}
                    onMouseEnter={() => setActiveIndex(flatIdx)}
                    onClick={item.run}
                  >
                    <span className={styles.itemLeft}>
                      <Icon size={15} strokeWidth={1.5} className={styles.itemIcon} aria-hidden="true" />
                      <span className={styles.itemText}>
                        <span className={styles.itemTitle}>{item.title}</span>
                        <span className={styles.itemSub}>{item.subtitle}</span>
                      </span>
                    </span>
                    {item.meta && <span className={styles.itemMeta}>{item.meta}</span>}
                  </button>
                );
              })}
            </div>
          ))
        )}
      </div>

      <div className={styles.footer}>
        <div className={styles.hints}>
          <span className={styles.hint}><kbd className="kbd">↑↓</kbd> navigate</span>
          <span className={styles.hint}><kbd className="kbd">↵</kbd> select</span>
          <span className={styles.hint}><kbd className="kbd">esc</kbd> close</span>
        </div>
        <span>Watchman local workspace</span>
      </div>
    </m.dialog>
  );
}
