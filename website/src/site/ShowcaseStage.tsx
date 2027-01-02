import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AnimatePresence,
  m,
  useInView,
  useReducedMotion,
} from 'motion/react';
import {
  Activity,
  Archive,
  Calendar,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileCode2,
  Filter,
  GitBranch,
  KeyRound,
  Lock,
  Maximize2,
  PanelLeft,
  Plus,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  SlidersHorizontal,
  Terminal,
} from 'lucide-react';
import { WatchmanMark } from '../components/ui/WatchmanMark';

/* =============================================================================
 * 1. Animated Benchmark Chart Strip
 *    Liquid smoked-glass panel with smooth tabular count, monochrome delta,
 *    faint gridlines, projected dotted trail, and self-drawing titanium curve.
 * ========================================================================== */

const BENCH_STEPS = [
  {
    id: 'decode',
    kicker: 'Layer 1',
    title: 'Decode & peel every evasion trick',
    desc: 'Watchman decodes base64, hex, URL, and Unicode tags, then unpacks nested gzip, zip, and tar layers before scanning.',
    targetPct: 62,
    delta: 'Base + decode',
    progress: 0.42,
    countLabel: '23 / 37 vectors caught',
  },
  {
    id: 'ssrf',
    kicker: 'Layer 2',
    title: 'Pin DNS and block private networks',
    desc: 'Every resolved IP is verified against IANA reserved ranges and pinned at dial time so redirects cannot hit cloud metadata.',
    targetPct: 84,
    delta: '+22 pts',
    progress: 0.74,
    countLabel: '31 / 37 vectors caught',
  },
  {
    id: 'all',
    kicker: 'Verified suite',
    title: 'Full benchmark blocked cleanly',
    desc: 'All 37 offline attack vectors blocked with 0 false positives across 13 benign fixtures at 14 µs median latency.',
    targetPct: 100,
    delta: '+16 pts',
    progress: 1.0,
    countLabel: '37 / 37 vectors blocked',
  },
] as const;

const CHART_POINTS = [
  [0, 108],
  [28, 106],
  [56, 103],
  [84, 98],
  [112, 95],
  [140, 88],
  [168, 82],
  [196, 75],
  [224, 67],
  [252, 60],
  [280, 52],
  [308, 43],
  [336, 36],
  [364, 28],
  [392, 22],
  [420, 16],
] as const;

const CHART_PATH_D = CHART_POINTS.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x} ${y}`).join(' ');

export function AnimatedBenchmarkStrip() {
  const sectionRef = useRef<HTMLElement>(null);
  const inView = useInView(sectionRef, { amount: 0.35, once: false });
  const prefersReduced = useReducedMotion();
  const [stepIdx, setStepIdx] = useState(0);
  const [displayPct, setDisplayPct] = useState(prefersReduced ? 100 : 62);

  const active = BENCH_STEPS[stepIdx] ?? BENCH_STEPS[0];
  const prevPctRef = useRef(prefersReduced ? 100 : 62);

  useEffect(() => {
    if (!inView || prefersReduced) return;
    const timer = window.setInterval(() => {
      setStepIdx((prev) => (prev + 1) % BENCH_STEPS.length);
    }, 3200);
    return () => window.clearInterval(timer);
  }, [inView, prefersReduced]);

  useEffect(() => {
    if (prefersReduced) return;
    const target = active.targetPct;
    const start = prevPctRef.current;
    if (start === target) return;
    const t0 = performance.now();
    const dur = 680;
    let raf = 0;
    const tick = (now: number) => {
      const p = Math.min(1, (now - t0) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      const val = Math.round(start + (target - start) * eased);
      prevPctRef.current = val;
      setDisplayPct(val);
      if (p < 1) raf = window.requestAnimationFrame(tick);
    };
    raf = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(raf);
  }, [active.targetPct, prefersReduced]);

  const shownPct = prefersReduced ? 100 : displayPct;
  const pathLength = prefersReduced ? 1 : active.progress;

  return (
    <section
      ref={sectionRef}
      id="benchmark"
      className="wm-bench-band"
      aria-labelledby="bench-heading"
    >
      <div className="wm-wrap wm-bench-grid">
        <div className="wm-bench-copy">
          <span className="wm-sp quiet" style={{ width: 'fit-content' }}>
            {active.kicker}
          </span>
          <AnimatePresence mode="wait" initial={false}>
            <m.div
              key={active.id}
              initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 10, filter: 'blur(4px)' }}
              animate={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
              exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -8, filter: 'blur(4px)' }}
              transition={{ duration: 0.34, ease: [0.22, 1, 0.36, 1] }}
              className="wm-bench-text-wrap"
            >
              <h2 id="bench-heading" className="wm-bench-h">
                {active.title}
              </h2>
              <p className="wm-bench-p">{active.desc}</p>
            </m.div>
          </AnimatePresence>

          <div className="wm-step-dots" role="tablist" aria-label="Benchmark inspection layers">
            {BENCH_STEPS.map((s, idx) => {
              const on = idx === stepIdx;
              return (
                <button
                  key={s.id}
                  type="button"
                  role="tab"
                  aria-selected={on}
                  aria-label={`${s.kicker}: ${s.title}`}
                  className={`wm-step-dot${on ? ' is-on' : ''}`}
                  onClick={() => setStepIdx(idx)}
                />
              );
            })}
          </div>
        </div>

        <div className="wm-bench-visual">
          <div className="wm-chart-card wm-liquid-shell">
            <span className="wm-liquid-rim" aria-hidden="true" />
            <div className="wm-chart-ghost" aria-hidden="true">
              <span>Instruction</span>
              <p>Peel nested archives, verify public DNS pins, and redact secrets before any outbound byte leaves the host.</p>
            </div>

            <div className="wm-chart-main">
              <div className="wm-chart-label">Offline vectors · {active.countLabel}</div>
              <div className="wm-chart-stat-row">
                <div className="wm-chart-num">
                  {shownPct}
                  <span>%</span>
                </div>
                <m.span
                  key={active.delta}
                  initial={prefersReduced ? false : { opacity: 0, scale: 0.9, y: 3 }}
                  animate={{ opacity: 1, scale: 1, y: 0 }}
                  transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }}
                  className="wm-sp ring"
                >
                  {active.delta}
                </m.span>
              </div>

              <svg
                viewBox="0 0 420 124"
                className="wm-chart-svg"
                role="img"
                aria-label={`Benchmark coverage reaching ${shownPct}%`}
              >
                {[22, 50, 78, 106].map((y) => (
                  <line
                    key={y}
                    x1="0"
                    y1={y}
                    x2="420"
                    y2={y}
                    stroke="rgba(255,255,255,0.06)"
                    strokeWidth="1"
                  />
                ))}
                <path
                  d={CHART_PATH_D}
                  fill="none"
                  stroke="rgba(255,255,255,0.16)"
                  strokeWidth="1.5"
                  strokeDasharray="2 5"
                  strokeLinecap="round"
                />
                <m.path
                  d={CHART_PATH_D}
                  fill="none"
                  stroke="#f5f5f7"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  initial={false}
                  animate={{ pathLength }}
                  transition={{ duration: prefersReduced ? 0 : 0.95, ease: [0.22, 1, 0.36, 1] }}
                />
              </svg>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

/* =============================================================================
 * 2. Scroll-Linked Liquid Glass 3D Tilt-Up OS Window
 *    STRICT monotonic choreography (zero mismatched boolean states!):
 *      0.00 - 0.16 : Words blur-in left-to-right; flat empty glass wireframe sits below.
 *      0.16 - 0.28 : Headline sits 100% RAZOR SHARP above the clean glass slab.
 *      0.28 - 0.44 : Headline fades up smoothly; slab tilts upright (rotateX 54° -> 0°).
 *      0.34 - 0.52 : Detached 3D left icon rail floats & docks smoothly into place.
 *      0.40 - 0.52 : Top bar hydrates from blur -> sharp.
 *      0.46 - 0.58 : Main table header, tabs, and filter chips hydrate.
 *      0.52 - 0.72 : Ledger rows cascade strictly top-to-bottom.
 *      0.62 - 0.72 : Right inspector header hydrates.
 *      0.66 - 0.88 : Right step cards cascade strictly top-to-bottom.
 *      0.86 - 0.96 : Summary footer resolves sharp last.
 * ========================================================================== */

interface CheckStep {
  readonly title: string;
  readonly sub: string;
  readonly metric?: string;
}

interface LedgerRow {
  readonly id: string;
  readonly title: string;
  readonly status: 'Blocked' | 'Allowed' | 'Waiting';
  readonly date: string;
  readonly agent: string;
  readonly summary: string;
  readonly steps: readonly CheckStep[];
  readonly footerNote: string;
}

const LEDGER_ROWS: readonly LedgerRow[] = [
  {
    id: 'REQ-2049',
    title: 'Block OPENAI_API_KEY upload to paste.example.org',
    status: 'Blocked',
    date: 'Live',
    agent: 'Claude Code',
    summary: 'Outbound POST body contained an API key pattern; dropped before dialing upstream.',
    footerNote: '6 of 6 checks complete',
    steps: [
      { title: 'Capture outbound request', sub: 'HTTP forward proxy · POST /upload', metric: '2.1 KB' },
      { title: 'Normalize & decode payload', sub: 'URL, JSON, and Unicode tag decoding', metric: '100%' },
      { title: 'Peel nested archive layers', sub: 'No compressed wrapper detected', metric: 'Clean' },
      { title: 'Secret & entropy inspection', sub: 'Matched high-entropy API key signature', metric: 'Hit' },
      { title: 'Deterministic policy gate', sub: 'Safety floor rule dlp_match triggered', metric: 'Deny' },
      { title: 'Seal redacted receipt', sub: 'SHA-256 + SHA3-256 Merkle entry appended', metric: 'Signed' },
    ],
  },
  {
    id: 'REQ-2048',
    title: 'Stop cloud metadata SSRF 169.254.169.254',
    status: 'Blocked',
    date: 'Live',
    agent: 'Cursor',
    summary: 'Link-local IAM credential request rejected prior to socket connect.',
    footerNote: '5 of 5 checks complete',
    steps: [
      { title: 'Parse destination URL', sub: 'http://169.254.169.254/latest/meta-data' },
      { title: 'IANA IP classification', sub: 'Matched link-local metadata range', metric: 'Hit' },
      { title: 'Redirect hop inspection', sub: 'Prevented redirect into private subnet', metric: '0 hops' },
      { title: 'Policy precedence gate', sub: 'Safety floor rule ssrf_metadata', metric: 'Deny' },
      { title: 'Emit block header & receipt', sub: 'X-Watchman-Block-Reason: ssrf_metadata', metric: 'Signed' },
    ],
  },
  {
    id: 'MCP-2047',
    title: 'Deny MCP write to ~/.mcp/settings.json',
    status: 'Blocked',
    date: 'Live',
    agent: 'MCP stdio',
    summary: 'Tool call attempted to modify a protected agent control file.',
    footerNote: '5 of 5 checks complete',
    steps: [
      { title: 'Intercept JSON-RPC call', sub: 'tools/call · update_config' },
      { title: 'Verify tool integrity hash', sub: 'Compared against signed baseline manifest', metric: 'Checked' },
      { title: 'Control-file write guard', sub: 'Matched protected ~/.mcp/ path', metric: 'Hit' },
      { title: 'Taint auto-escalation', sub: 'Elevated session enforcement posture', metric: 'Deny' },
      { title: 'Record signed audit entry', sub: 'Receipt v2 appended with redaction', metric: 'Signed' },
    ],
  },
  {
    id: 'REQ-2046',
    title: 'Peel base64(gzip(tar(.env.prod))) payload',
    status: 'Blocked',
    date: 'Live',
    agent: 'Python agent',
    summary: 'Secret hidden across three nested encoding and archive wrappers was caught.',
    footerNote: '5 of 5 checks complete',
    steps: [
      { title: 'Detect encoded envelope', sub: 'Base64 stream identified in HTTP body' },
      { title: 'Decompress gzip stream', sub: 'Magic bytes 1f 8b extracted safely', metric: 'Layer 1' },
      { title: 'Walk tar archive member', sub: 'Found hidden .env.prod file', metric: 'Layer 2' },
      { title: 'DLP secret scanner', sub: 'Redacted credential before leaving host', metric: 'Hit' },
      { title: 'Seal receipt in Merkle tree', sub: 'Offline-verifiable via CLI & WASM', metric: 'Signed' },
    ],
  },
  {
    id: 'MCP-2045',
    title: 'Hold deploy_service for human approval',
    status: 'Waiting',
    date: 'Live',
    agent: 'MCP HTTP',
    summary: 'Production deployment paused pending a single-use operator grant.',
    footerNote: 'Held · awaiting sign-off',
    steps: [
      { title: 'Validate MCP envelope', sub: 'tools/call · deploy_service' },
      { title: 'Schema & drift verification', sub: 'Tool matches locked baseline', metric: '100%' },
      { title: 'Policy precedence check', sub: 'Matched require_approval rule', metric: 'Hold' },
      { title: 'Await single-use token', sub: 'Rejects replay and parameter drift', metric: 'Wait' },
    ],
  },
  {
    id: 'REQ-2044',
    title: 'Pin resolved IP for api.example.com',
    status: 'Allowed',
    date: 'Live',
    agent: 'Claude Code',
    summary: 'Public HTTPS call pinned against DNS rebinding and stamped with mediation header.',
    footerNote: '5 of 5 checks passed',
    steps: [
      { title: 'Resolve A/AAAA records', sub: 'Verified globally routable public IP', metric: 'Clean' },
      { title: 'Pin IP at dial time', sub: 'Blocked TOCTOU DNS rebinding window', metric: 'Pinned' },
      { title: 'Scan request & headers', sub: 'Zero secrets or injection markers', metric: 'Clean' },
      { title: 'Attach mediation header', sub: 'RFC 8941 Watchman-Mediation signed', metric: 'v1' },
      { title: 'Forward & log receipt', sub: 'Upstream returned HTTP 200', metric: 'Signed' },
    ],
  },
  {
    id: 'REQ-2043',
    title: 'Allow public Go 1.26 documentation lookup',
    status: 'Allowed',
    date: 'Live',
    agent: 'Cursor',
    summary: 'Clean read-only documentation fetch allowed with 14 µs median scan overhead.',
    footerNote: '4 of 4 checks passed',
    steps: [
      { title: 'Check allowlist & IP range', sub: 'go.dev resolved to public IP', metric: 'Clean' },
      { title: 'Inspect query & response', sub: 'No prompt injection patterns found', metric: 'Clean' },
      { title: 'Enforce session budget', sub: 'Within request and token cap', metric: 'OK' },
      { title: 'Sign receipt & complete', sub: 'HTTP 200 forwarded cleanly', metric: 'Signed' },
    ],
  },
];

const UNVEIL_WORDS = 'Meet Watchman, the complete security boundary'.split(' ');
const STEP_ICONS = [Terminal, Shield, Archive, KeyRound, Lock, CheckCircle2] as const;

function clamp01(v: number): number {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function easeOutCubic(t: number): number {
  return 1 - Math.pow(1 - t, 3);
}

function ramp(p: number, start: number, end: number): number {
  return easeOutCubic(clamp01((p - start) / Math.max(0.0001, end - start)));
}

function applyReveal(el: HTMLElement | null | undefined, t: number, dy = 8): void {
  if (!el) return;
  el.style.opacity = t.toFixed(3);
  el.style.transform = t >= 0.995 ? 'translate3d(0,0,0)' : `translate3d(0,${((1 - t) * dy).toFixed(2)}px,0)`;
}

export function ProductUnveil() {
  const containerRef = useRef<HTMLElement>(null);
  const shaftRef = useRef<HTMLDivElement>(null);
  const headRef = useRef<HTMLDivElement>(null);
  const wordRefs = useRef<Array<HTMLSpanElement | null>>([]);
  const winRef = useRef<HTMLDivElement>(null);
  const sheenRef = useRef<HTMLSpanElement>(null);
  const railRef = useRef<HTMLDivElement>(null);
  const topBarRef = useRef<HTMLDivElement>(null);
  const paneHeadRef = useRef<HTMLDivElement>(null);
  const rowRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const rightHeadRef = useRef<HTMLDivElement>(null);
  const stepRefs = useRef<Array<HTMLDivElement | null>>([]);
  const rightFootRef = useRef<HTMLDivElement>(null);

  const prefersReduced = useReducedMotion();
  const [selectedId, setSelectedId] = useState<string>(LEDGER_ROWS[0]!.id);
  const [filterMode, setFilterMode] = useState<'All' | 'Blocked' | 'Allowed'>('All');
  const [clickSeq, setClickSeq] = useState(0);

  const visibleRows = useMemo(
    () =>
      filterMode === 'All'
        ? LEDGER_ROWS
        : LEDGER_ROWS.filter((r) => r.status === filterMode),
    [filterMode],
  );

  const selectedRow =
    LEDGER_ROWS.find((r) => r.id === selectedId) ?? LEDGER_ROWS[0]!;
  const activeRow = visibleRows.some((r) => r.id === selectedRow.id)
    ? selectedRow
    : (visibleRows[0] ?? selectedRow);

  const paintRef = useRef<(force?: boolean) => void>(() => {});

  // Deterministic imperative scroll driver — 100% locked to viewport geometry,
  // zero Motion/AnimatePresence/backdrop-filter desync across Chrome, Safari, and Lenis.
  useEffect(() => {
    if (prefersReduced) return;

    let lastP = -1;
    const paint = (force = false) => {
      const container = containerRef.current;
      if (!container) return;

      // On stacked mobile/tablet viewports (non-sticky stage), render headline and
      // every row/step card immediately instead of hiding them behind scroll ramps.
      const isStacked = window.matchMedia('(max-width: 63.99rem)').matches;
      if (isStacked) {
        if (!force && lastP === -2) return;
        lastP = -2;
        if (shaftRef.current) {
          shaftRef.current.style.transform = 'translate3d(0,0,0)';
          shaftRef.current.style.opacity = '1';
        }
        if (headRef.current) {
          headRef.current.style.opacity = '1';
          headRef.current.style.transform = 'translate3d(0,0,0)';
        }
        wordRefs.current.forEach((el) => {
          if (!el) return;
          el.style.opacity = '1';
          el.style.transform = 'translate3d(0,0,0)';
        });
        if (winRef.current) {
          winRef.current.style.opacity = '1';
          winRef.current.style.transform = 'translate3d(0,0,0)';
        }
        if (sheenRef.current) {
          sheenRef.current.style.transform = 'translate3d(-120%,0,0) skewX(-18deg)';
        }
        if (railRef.current) {
          railRef.current.style.opacity = '1';
          railRef.current.style.transform = 'translate3d(0,0,0)';
        }
        applyReveal(topBarRef.current, 1);
        applyReveal(paneHeadRef.current, 1);
        rowRefs.current.forEach((el) => applyReveal(el, 1));
        applyReveal(rightHeadRef.current, 1);
        stepRefs.current.forEach((el) => applyReveal(el, 1));
        applyReveal(rightFootRef.current, 1);
        return;
      }

      const rect = container.getBoundingClientRect();
      const total = Math.max(1, rect.height - window.innerHeight);
      const p = clamp01(-rect.top / total);
      if (!force && Math.abs(p - lastP) < 0.0005) return;
      lastP = p;

      // 1. Directional volumetric platinum spotlight
      if (shaftRef.current) {
        const sx = -4 + p * 10;
        const so = p < 0.25 ? 0.68 + (p / 0.25) * 0.32 : p > 0.85 ? 1 - ((p - 0.85) / 0.15) * 0.3 : 1;
        shaftRef.current.style.transform = `translate3d(${sx.toFixed(2)}%,0,0)`;
        shaftRef.current.style.opacity = so.toFixed(3);
      }

      // 2. Headline word-by-word blur-to-sharp (0.00 -> 0.18), sharp hold (0.18 -> 0.23), clean exit (0.23 -> 0.35)
      const headExit = ramp(p, 0.23, 0.35);
      if (headRef.current) {
        headRef.current.style.opacity = (1 - headExit).toFixed(3);
        headRef.current.style.transform = `translate3d(0,${(-headExit * 72).toFixed(2)}px,0)`;
      }
      wordRefs.current.forEach((el, idx) => {
        if (!el) return;
        const start = (idx / Math.max(1, UNVEIL_WORDS.length)) * 0.12;
        const t = ramp(p, start, start + 0.08);
        el.style.opacity = (0.14 + t * 0.86).toFixed(3);
        el.style.transform = t >= 0.995 ? 'translate3d(0,0,0)' : `translate3d(0,${((1 - t) * 14).toFixed(2)}px,0)`;
      });

      // 3. 3D Liquid Glass slab rises from flat wireframe (rotateX 54° -> 0°, 0.22 -> 0.48)
      const tilt = ramp(p, 0.22, 0.48);
      const scale = 0.86 + tilt * 0.14;
      const winY = (1 - tilt) * 128;
      const rotX = (1 - tilt) * 54;
      if (winRef.current) {
        winRef.current.style.opacity = (0.7 + ramp(p, 0.0, 0.14) * 0.3).toFixed(3);
        winRef.current.style.transform =
          tilt >= 0.995
            ? 'translate3d(0,0,0) scale(1) rotateX(0deg)'
            : `translate3d(0,${winY.toFixed(2)}px,0) scale(${scale.toFixed(4)}) rotateX(${rotX.toFixed(2)}deg)`;
      }
      if (sheenRef.current) {
        const sweep = -120 + ramp(p, 0.18, 0.88) * 320;
        sheenRef.current.style.transform = `translate3d(${sweep.toFixed(2)}%,0,0) skewX(-18deg)`;
      }

      // 4. Detached vertical icon rail floats left & docks cleanly into slot (pure GPU transform + opacity)
      const railT = ramp(p, 0.22, 0.48);
      if (railRef.current) {
        const rx = (1 - railT) * -60;
        const ry = (1 - railT) * -20;
        railRef.current.style.opacity = railT.toFixed(3);
        railRef.current.style.transform =
          railT >= 0.995 ? 'translate3d(0,0,0)' : `translate3d(${rx.toFixed(2)}px,${ry.toFixed(2)}px,0)`;
      }

      // 5. Top bar & main table header (strictly AFTER rail begins docking!)
      applyReveal(topBarRef.current, ramp(p, 0.36, 0.46), 6);
      applyReveal(paneHeadRef.current, ramp(p, 0.44, 0.54), 8);

      // 6. Ledger rows cascade strictly top-to-bottom (0.50 -> 0.72)
      rowRefs.current.forEach((el, idx) => {
        const start = 0.5 + idx * 0.024;
        applyReveal(el, ramp(p, start, start + 0.09), 6);
      });

      // 7. Right inspector header -> step cards cascade -> summary footer (0.64 -> 0.96)
      applyReveal(rightHeadRef.current, ramp(p, 0.63, 0.73), 8);
      stepRefs.current.forEach((el, idx) => {
        if (!el) return;
        const start = 0.69 + idx * 0.036;
        applyReveal(el, ramp(p, start, start + 0.095), 8);
      });
      applyReveal(rightFootRef.current, ramp(p, 0.88, 0.96), 6);
    };

    let raf = 0;
    const onScroll = () => {
      if (raf) return;
      raf = window.requestAnimationFrame(() => {
        raf = 0;
        paint();
      });
    };

    paintRef.current = paint;
    paint(true);
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    return () => {
      if (raf) window.cancelAnimationFrame(raf);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  }, [prefersReduced]);

  // Repaint newly mounted rows/steps immediately when filter or selected row changes
  const scheduleRepaint = () => {
    window.requestAnimationFrame(() => paintRef.current(true));
  };

  const handleSelectRow = (id: string) => {
    setSelectedId(id);
    setClickSeq((c) => c + 1);
    scheduleRepaint();
  };

  const handleSetFilter = (tab: 'All' | 'Blocked' | 'Allowed') => {
    setFilterMode(tab);
    scheduleRepaint();
  };

  if (prefersReduced) {
    return (
      <section id="product" className="wm-unveil-reduced" aria-label="Product showcase">
        <div className="wm-wrap">
          <h2 className="wm-pv-h" style={{ marginBottom: '48px' }}>
            Meet Watchman, the complete security boundary
          </h2>
          <div className="wm-os-window wm-liquid-shell">
            <div className="wm-os-main">
              <div className="wm-os-top">
                <span>Requests</span>
                <span className="wm-cnt">1 / {LEDGER_ROWS.length}</span>
              </div>
              <div className="wm-os-split">
                <div className="wm-os-table-pane">
                  {LEDGER_ROWS.map((r) => (
                    <div key={r.id} className="wm-os-row">
                      <span className="wm-mono-muted">{r.id}</span>
                      <span className="wm-os-row-t">{r.title}</span>
                      <span className={`wm-sp ${r.status === 'Blocked' ? 'solid' : r.status === 'Waiting' ? 'ring' : 'quiet'}`}>{r.status}</span>
                    </div>
                  ))}
                </div>
                <div className="wm-os-detail-pane">
                  <h3 className="wm-os-detail-title">{activeRow.title}</h3>
                  <div className="wm-os-steps-inner">
                    {activeRow.steps.map((s) => (
                      <div key={s.title} className="wm-step-card">
                        <div className="wm-step-copy">
                          <strong>{s.title}</strong>
                          <span>{s.sub}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section id="product" ref={containerRef} className="wm-pvx-tall" aria-label="Interactive security workspace showcase">
      <div className="wm-pvx-sticky-stage">
        <div ref={shaftRef} className="wm-studio-shaft" aria-hidden="true" />
        <div className="wm-dither" aria-hidden="true" />

        <div ref={headRef} className="wm-pvx-head-float">
          <h2 className="wm-pv-h">
            {UNVEIL_WORDS.map((word, idx) => (
              <span
                key={`${word}-${idx}`}
                ref={(el) => {
                  wordRefs.current[idx] = el;
                }}
                className="wm-hw"
              >
                {word}
              </span>
            ))}
          </h2>
        </div>

        <div className="wm-os-perspective">
          <div
            ref={winRef}
            className="wm-os-window wm-liquid-shell"
            style={{ transformOrigin: '50% 62%' }}
          >
            <span className="wm-liquid-rim" aria-hidden="true" />
            <span className="wm-corner-catch wm-catch-l" aria-hidden="true" />
            <span className="wm-corner-catch wm-catch-r" aria-hidden="true" />
            <span className="wm-sweep-clip" aria-hidden="true">
              <span ref={sheenRef} className="wm-glass-sweep" />
            </span>

            {/* Detached floating glass rail (no nested backdrop-filter) */}
            <div ref={railRef} className="wm-os-rail">
              <div className="wm-os-rail-inner">
                <WatchmanMark size={24} tone="dark" />
                {[Activity, SlidersHorizontal, FileCode2, Shield, Server, GitBranch, Terminal].map((Icon, i) => (
                  <span key={i} className={`wm-os-ri${i === 3 ? ' on' : ''}`} aria-hidden="true">
                    <Icon size={16} strokeWidth={1.6} />
                  </span>
                ))}
                <div className="wm-os-rail-sep" aria-hidden="true" />
                {['CC', 'CU', 'MC', 'PY'].map((code) => (
                  <span key={code} className="wm-os-agent" aria-hidden="true">{code}</span>
                ))}
              </div>
            </div>

            <div className="wm-os-main">
              <div className="wm-os-top-frame">
                <div ref={topBarRef} className="wm-os-top">
                  <div className="wm-os-top-l">
                    <PanelLeft size={14} strokeWidth={1.6} style={{ color: '#86868e' }} />
                    <span>Requests</span>
                  </div>
                  <div className="wm-os-top-r">
                    <span className="wm-cnt">
                      {LEDGER_ROWS.findIndex((r) => r.id === activeRow.id) + 1} / {LEDGER_ROWS.length}
                    </span>
                    <ChevronUp size={13} strokeWidth={1.7} />
                    <ChevronDown size={13} strokeWidth={1.7} />
                    <Search size={13} strokeWidth={1.7} />
                    <WatchmanMark size={18} tone="dark" />
                  </div>
                </div>
              </div>

              <div className="wm-os-split">
                <div className="wm-os-table-pane">
                  <div className="wm-os-head-frame">
                    <div ref={paneHeadRef} className="wm-os-table-head">
                      <div className="wm-os-title-row">
                        <div>
                          <div className="wm-os-h">Requests</div>
                          <div className="wm-os-sub">Overview of mediated actions in this workspace</div>
                        </div>
                        <button type="button" className="wm-os-create">
                          <Plus size={12} strokeWidth={2} />
                          <span>New rule</span>
                        </button>
                      </div>

                      <div className="wm-os-tabs" role="tablist" aria-label="Filter requests">
                        {(['All', 'Blocked', 'Allowed'] as const).map((tab) => (
                          <button
                            key={tab}
                            type="button"
                            role="tab"
                            aria-selected={filterMode === tab}
                            className={`wm-os-tab${filterMode === tab ? ' on' : ''}`}
                            onClick={() => handleSetFilter(tab)}
                          >
                            {tab}
                          </button>
                        ))}
                      </div>

                      <div className="wm-os-filters" aria-hidden="true">
                        <span className="wm-os-fchip"><Filter size={11} strokeWidth={1.7} /> Status</span>
                        <span className="wm-os-fchip"><ShieldCheck size={11} strokeWidth={1.7} /> Agent</span>
                        <span className="wm-os-fchip"><Calendar size={11} strokeWidth={1.7} /> Last 24h</span>
                        <span className="wm-os-fchip" style={{ marginLeft: 'auto' }}><SlidersHorizontal size={11} strokeWidth={1.7} /> View</span>
                      </div>
                    </div>
                  </div>

                  <div className="wm-os-rows">
                    {visibleRows.map((row, idx) => {
                      const isSel = row.id === activeRow.id;
                      return (
                        <button
                          key={row.id}
                          ref={(el) => {
                            rowRefs.current[idx] = el;
                          }}
                          type="button"
                          className={`wm-os-row${isSel ? ' is-sel' : ''}`}
                          onClick={() => handleSelectRow(row.id)}
                        >
                          <span className="wm-os-chk" aria-hidden="true" />
                          <span className="wm-mono wm-os-id">{row.id}</span>
                          <span className="wm-os-row-t">{row.title}</span>
                          <span className={`wm-sp ${row.status === 'Blocked' ? 'solid' : row.status === 'Waiting' ? 'ring' : 'quiet'}`}>
                            {row.status}
                          </span>
                          <span className="wm-os-date">{row.date}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="wm-os-detail-pane">
                  <div ref={rightHeadRef} className="wm-os-detail-head">
                    <div className="wm-os-detail-meta">
                      <span className="wm-mono-muted">{activeRow.id}</span>
                      <span className={`wm-sp ${activeRow.status === 'Blocked' ? 'solid' : activeRow.status === 'Waiting' ? 'ring' : 'quiet'}`}>
                        {activeRow.status}
                      </span>
                      <span className="wm-acc">{activeRow.agent}</span>
                      <Maximize2 size={12} strokeWidth={1.6} style={{ marginLeft: 'auto', color: '#737373' }} aria-hidden="true" />
                    </div>
                    <h3 className="wm-os-detail-title">{activeRow.title}</h3>
                  </div>

                  <div className="wm-os-steps">
                    <div key={`${activeRow.id}-${clickSeq}`} className="wm-os-steps-inner">
                      {activeRow.steps.map((step, i) => {
                        const Icon = STEP_ICONS[i % STEP_ICONS.length] ?? ShieldCheck;
                        return (
                          <div
                            key={step.title}
                            ref={(el) => {
                              stepRefs.current[i] = el;
                            }}
                            className="wm-step-card"
                          >
                            <span className="wm-step-icon" aria-hidden="true">
                              <Icon size={14} strokeWidth={1.6} />
                            </span>
                            <div className="wm-step-copy">
                              <strong>{step.title}</strong>
                              <span>{step.sub}</span>
                            </div>
                            {step.metric && <span className="wm-step-metric">{step.metric}</span>}
                            <CheckCircle2 size={14} strokeWidth={1.6} className="wm-step-ok" aria-hidden="true" />
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  <div ref={rightFootRef} className="wm-os-detail-foot">
                    <span className={`wm-sp ${activeRow.status === 'Blocked' ? 'solid' : activeRow.status === 'Waiting' ? 'ring' : 'quiet'}`}>
                      {activeRow.status === 'Blocked' ? (
                        <ShieldX size={12} strokeWidth={2} />
                      ) : activeRow.status === 'Waiting' ? (
                        <ShieldAlert size={12} strokeWidth={2} />
                      ) : (
                        <CheckCircle2 size={12} strokeWidth={2} />
                      )}
                      {activeRow.status}
                    </span>
                    <span>{activeRow.footerNote}</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
