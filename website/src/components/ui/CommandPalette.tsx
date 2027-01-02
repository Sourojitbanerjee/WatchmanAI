import { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import {
  Activity,
  ArrowUpRight,
  BookOpen,
  Compass,
  CornerDownLeft,
  FileCode2,
  GitBranch,
  LayoutDashboard,
  Lock,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { DOC_GROUPS, QUICK_START_COMMANDS } from '../../data/documentation';
import { DEMO_SCENARIOS } from '../../data/demoScenarios';
import { REPO_URL } from '../../data/navigation';
import type { ConsoleViewId } from '../../data/consoleData';
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard';
import { cn } from '../../lib/cn';
import { lockPageScroll } from '../../lib/gsapEngine';
import { DURATION, EASE_OUT } from '../../lib/motion';
import styles from './CommandPalette.module.css';

interface CommandItem {
  readonly id: string;
  readonly group: 'Actions' | 'Console' | 'Website' | 'Fixtures' | 'Docs';
  readonly title: string;
  readonly subtitle: string;
  readonly shortcut?: readonly string[];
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

const DISPLAY_REPO_URL = REPO_URL.replace(/^https?:\/\//, '');

export function CommandPalette(props: CommandPaletteProps) {
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    if (!props.open) return;
    return lockPageScroll();
  }, [props.open]);

  return (
    <AnimatePresence>
      {props.open && (
        <m.div
          className={styles.backdrop}
          data-lenis-prevent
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
  const itemRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const { copy } = useCopyToClipboard();

  const items = useMemo<CommandItem[]>(() => {
    const closeAnd = (fn: () => void) => () => {
      onClose();
      fn();
    };

    const actionItems: CommandItem[] = [
      mode === 'site'
        ? {
            id: 'a-switch',
            group: 'Actions',
            title: 'Open Watchman Console',
            subtitle: 'Fixture workspace, event ledger, and policy simulator',
            keywords: 'open console app workspace dashboard',
            icon: LayoutDashboard,
            run: closeAnd(() => onOpenConsole('overview')),
          }
        : {
            id: 'a-switch',
            group: 'Actions',
            title: 'Return to Website',
            subtitle: 'Product overview, walkthrough, and egress coverage',
            keywords: 'website marketing landing home',
            icon: Compass,
            run: closeAnd(() => onOpenSite('top')),
          },
      {
        id: 'a-copy',
        group: 'Actions',
        title: 'Copy quickstart commands',
        subtitle: 'go build, check, test, explain, run',
        meta: 'Copy',
        keywords: 'copy cli build quickstart',
        icon: Terminal,
        run: closeAnd(() => {
          void copy(QUICK_START_COMMANDS);
        }),
      },
      {
        id: 'a-gh',
        group: 'Actions',
        title: 'Open GitHub repository',
        subtitle: DISPLAY_REPO_URL,
        meta: 'GitHub',
        keywords: 'github repo source code',
        icon: GitBranch,
        run: closeAnd(() => {
          window.open(REPO_URL, '_blank', 'noopener,noreferrer');
        }),
      },
    ];

    const consoleItems: CommandItem[] = [
      { id: 'c-overview', group: 'Console', title: 'Console overview', subtitle: 'Enforcement summary, 6-state matrix, and egress map', shortcut: ['G', 'O'], keywords: 'console dashboard app overview', icon: LayoutDashboard, run: closeAnd(() => onOpenConsole('overview')) },
      { id: 'c-events', group: 'Console', title: 'Security events', subtitle: 'Sortable fixture ledger and receipt v2 inspector', shortcut: ['G', 'E'], keywords: 'events logs table filter allow block warn contain kill', icon: ShieldAlert, run: closeAnd(() => onOpenConsole('events')) },
      { id: 'c-policies', group: 'Console', title: 'Policy decisions', subtitle: 'Precedence ladder and deterministic evaluator', shortcut: ['G', 'P'], keywords: 'policy rules precedence simulator safety floor', icon: Lock, run: closeAnd(() => onOpenConsole('policies')) },
      { id: 'c-agents', group: 'Console', title: 'Agent activity', subtitle: 'Tracked sessions, ConnRegistry, and kill switch simulation', shortcut: ['G', 'A'], keywords: 'agents sessions kill switch contain sandbox', icon: Activity, run: closeAnd(() => onOpenConsole('agents')) },
      { id: 'c-evidence', group: 'Console', title: 'Audit evidence', subtitle: 'Receipt v2 chain tamper and correction simulator', shortcut: ['G', 'V'], keywords: 'evidence receipt v2 ed25519 chain flight recorder', icon: ShieldCheck, run: closeAnd(() => onOpenConsole('evidence')) },
      { id: 'c-remote', group: 'Console', title: 'Remote verification', subtitle: 'Six-level assurance boundary and supported sinks', shortcut: ['G', 'R'], keywords: 'remote sink webhook syslog splunk elastic s3', icon: Compass, run: closeAnd(() => onOpenConsole('remote')) },
      { id: 'c-config', group: 'Console', title: 'Configuration presets', subtitle: 'Inspect all 7 starter YAML files in configs/', shortcut: ['G', 'C'], keywords: 'yaml config strict balanced audit cursor claude hostile', icon: FileCode2, run: closeAnd(() => onOpenConsole('config')) },
      { id: 'c-system', group: 'Console', title: 'System status and egress', subtitle: 'Platform matrix and 27 registered network paths', shortcut: ['G', 'S'], keywords: 'status platform linux macos windows wasm egress registry', icon: Server, run: closeAnd(() => onOpenConsole('system')) },
    ];

    const siteItems: CommandItem[] = [
      { id: 's-top', group: 'Website', title: 'Overview', subtitle: 'Hero, install tabs, and key metrics', meta: '#top', keywords: 'home hero top website install', icon: Compass, run: closeAnd(() => onOpenSite('top')) },
      { id: 's-flow', group: 'Website', title: 'Firewall flow', subtitle: 'Interactive attack blocker simulation', meta: '#firewall-flow', keywords: 'firewall flow block api key ssrf mcp archive', icon: ShieldAlert, run: closeAnd(() => onOpenSite('firewall-flow')) },
      { id: 's-v02', group: 'Website', title: 'Security & PQ crypto', subtitle: 'ML-KEM, SLH-DSA, Merkle proofs, and sandboxing', meta: '#v02', keywords: 'post quantum pq crypto merkle wasm landlock seccomp', icon: Lock, run: closeAnd(() => onOpenSite('v02')) },
      { id: 's-demo', group: 'Website', title: 'Walkthrough', subtitle: '7-case interactive fixture bench', meta: '#demo', keywords: 'demo walkthrough mcp ssrf', icon: Terminal, run: closeAnd(() => onOpenSite('demo')) },
      { id: 's-arch', group: 'Website', title: 'How it works', subtitle: '6-stage pipeline and ConnRegistry diagram', meta: '#architecture', keywords: 'architecture diagram bypass', icon: Compass, run: closeAnd(() => onOpenSite('architecture')) },
      { id: 's-cap', group: 'Website', title: 'What it covers', subtitle: 'Capabilities matrix and explicit boundaries', meta: '#capabilities', keywords: 'capabilities dlp prompt injection', icon: ShieldCheck, run: closeAnd(() => onOpenSite('capabilities')) },
      { id: 's-net', group: 'Website', title: 'Network paths', subtitle: 'DNS pinning, CONNECT, and all 27 egress paths', meta: '#network', keywords: 'network ssrf connect tls bypass 27 paths', icon: Server, run: closeAnd(() => onOpenSite('network')) },
      { id: 's-ev', group: 'Website', title: 'Evidence', subtitle: 'Hash chain and remote assurance levels', meta: '#evidence', keywords: 'evidence archival receipt chain', icon: ShieldCheck, run: closeAnd(() => onOpenSite('evidence')) },
      { id: 's-faq', group: 'Website', title: 'FAQ', subtitle: 'Plain-English answers before you install', meta: '#faq', keywords: 'faq questions help free open source claude cursor', icon: BookOpen, run: closeAnd(() => onOpenSite('faq')) },
      { id: 's-docs', group: 'Website', title: 'Docs', subtitle: 'Install commands and embedded doc reader', meta: '#docs', keywords: 'docs install quickstart', icon: BookOpen, run: closeAnd(() => onOpenSite('docs')) },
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
        meta: 'External',
        keywords: `${l.label} ${l.detail} doc markdown`,
        icon: ArrowUpRight,
        run: closeAnd(() => {
          window.open(l.href, '_blank', 'noopener,noreferrer');
        }),
      })),
    );

    return [...actionItems, ...consoleItems, ...siteItems, ...fixtureItems, ...docItems];
  }, [copy, mode, onClose, onOpenConsole, onOpenSite]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.subtitle.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q),
    );
  }, [items, query]);

  const safeActiveIndex = filtered.length === 0 ? -1 : Math.min(activeIndex, filtered.length - 1);

  useEffect(() => {
    const t = window.setTimeout(() => inputRef.current?.focus(), 16);
    return () => window.clearTimeout(t);
  }, []);

  useEffect(() => {
    if (safeActiveIndex < 0) return;
    const node = itemRefs.current.get(safeActiveIndex);
    node?.scrollIntoView({ block: 'nearest' });
  }, [safeActiveIndex]);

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
      } else if (e.key === 'Enter' && safeActiveIndex >= 0 && filtered[safeActiveIndex]) {
        e.preventDefault();
        filtered[safeActiveIndex]?.run();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [filtered, onClose, safeActiveIndex]);

  const grouped = useMemo(() => {
    const map = new Map<CommandItem['group'], { item: CommandItem; flatIdx: number }[]>();
    filtered.forEach((item, flatIdx) => {
      const list = map.get(item.group) ?? [];
      list.push({ item, flatIdx });
      map.set(item.group, list);
    });
    return Array.from(map.entries());
  }, [filtered]);

  return (
    <m.dialog
      open
      aria-label="Command palette"
      data-lenis-prevent
      className={styles.dialog}
      initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: -12, scale: 0.985 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -8, scale: 0.99 }}
      transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
      onClick={(e) => e.stopPropagation()}
    >
      <div className={styles.searchRow}>
        <Search size={17} strokeWidth={1.6} className={styles.searchIcon} aria-hidden="true" />
        <input
          ref={inputRef}
          type="text"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActiveIndex(0);
          }}
          placeholder="Search console views, fixtures, or docs…"
          className={styles.input}
          aria-label="Search commands"
          autoComplete="off"
          spellCheck={false}
        />
        {query && (
          <button
            type="button"
            className={styles.clearBtn}
            onClick={() => {
              setQuery('');
              setActiveIndex(0);
              inputRef.current?.focus();
            }}
            aria-label="Clear search query"
          >
            <X size={14} strokeWidth={1.75} aria-hidden="true" />
          </button>
        )}
        <button type="button" className={styles.escBtn} onClick={onClose} aria-label="Close command palette">
          Esc
        </button>
      </div>

      <div
        className={styles.listWrap}
        data-lenis-prevent
        aria-label="Command results"
      >
        {filtered.length === 0 ? (
          <div className={styles.empty}>
            <p className={styles.emptyTitle}>No results for “{query}”</p>
            <p className={styles.emptySub}>Try searching for events, policy, egress, YAML, or docs.</p>
          </div>
        ) : (
          grouped.map(([groupName, groupEntries]) => (
            <div key={groupName} className={styles.group}>
              <div className={styles.groupLabel}>{groupName}</div>
              {groupEntries.map(({ item, flatIdx }) => {
                const isActive = flatIdx === safeActiveIndex;
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    ref={(node) => {
                      if (node) itemRefs.current.set(flatIdx, node);
                      else itemRefs.current.delete(flatIdx);
                    }}
                    type="button"
                    data-active={isActive ? 'true' : undefined}
                    className={cn(styles.itemBtn, isActive && styles.itemBtnActive)}
                    onMouseEnter={() => setActiveIndex(flatIdx)}
                    onClick={item.run}
                  >
                    <span className={styles.itemLeft}>
                      <span className={cn(styles.iconWrap, isActive && styles.iconWrapActive)}>
                        <Icon size={15} strokeWidth={1.6} aria-hidden="true" />
                      </span>
                      <span className={styles.itemText}>
                        <span className={styles.itemTitle}>{item.title}</span>
                        <span className={styles.itemSub}>{item.subtitle}</span>
                      </span>
                    </span>
                    <span className={styles.itemRight}>
                      {item.shortcut ? (
                        <span className={styles.shortcutRow} aria-hidden="true">
                          {item.shortcut.map((key) => (
                            <kbd key={key} className={styles.keycap}>
                              {key}
                            </kbd>
                          ))}
                        </span>
                      ) : (
                        item.meta && <span className={styles.itemMeta}>{item.meta}</span>
                      )}
                      {isActive && (
                        <span className={styles.enterHint} aria-hidden="true">
                          <CornerDownLeft size={12} strokeWidth={1.8} />
                        </span>
                      )}
                    </span>
                  </button>
                );
              })}
            </div>
          ))
        )}
      </div>

      <footer className={styles.footer}>
        <div className={styles.hints}>
          <span className={styles.hint}>
            <kbd className={styles.keycap}>↑↓</kbd>
            <span>Navigate</span>
          </span>
          <span className={styles.hint}>
            <kbd className={styles.keycap}>↵</kbd>
            <span>Open</span>
          </span>
          <span className={styles.hint}>
            <kbd className={styles.keycap}>Esc</kbd>
            <span>Close</span>
          </span>
        </div>
        <span className={styles.footerBrand}>
          Watchman · {filtered.length} {filtered.length === 1 ? 'item' : 'items'}
        </span>
      </footer>
    </m.dialog>
  );
}
