import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AnimatePresence,
  m,
  useInView,
  useReducedMotion,
  useScroll,
  useTransform,
  type MotionValue,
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

function BlurWord({
  word,
  index,
  total,
  progress,
}: {
  word: string;
  index: number;
  total: number;
  progress: MotionValue<number>;
}) {
  // Fast, razor-clean left-to-right resolve: ALL words are 100% sharp by progress 0.22!
  const start = 0.01 + (index / total) * 0.12;
  const end = start + 0.085;
  const opacity = useTransform(progress, [start, end], [0.22, 1]);
  const filter = useTransform(progress, [start, end], ['blur(10px)', 'blur(0px)']);
  const y = useTransform(progress, [start, end], [12, 0]);
  return (
    <m.span className="wm-hw" style={{ opacity, filter, y }}>
      {word}
    </m.span>
  );
}

function HydratedBlock({
  progress,
  range,
  children,
  className,
}: {
  progress: MotionValue<number>;
  range: [number, number];
  children: React.ReactNode;
  className?: string | undefined;
}) {
  const opacity = useTransform(progress, range, [0, 1]);
  const filter = useTransform(progress, range, ['blur(10px)', 'blur(0px)']);
  const y = useTransform(progress, range, [10, 0]);
  return (
    <m.div className={className} style={{ opacity, filter, y }}>
      {children}
    </m.div>
  );
}

const STEP_ICONS = [Terminal, Shield, Archive, KeyRound, Lock, CheckCircle2] as const;

export function ProductUnveil() {
  const containerRef = useRef<HTMLElement>(null);
  const prefersReduced = useReducedMotion();
  const [selectedId, setSelectedId] = useState<string>(LEDGER_ROWS[0]!.id);
  const [filterMode, setFilterMode] = useState<'All' | 'Blocked' | 'Allowed'>('All');
  const [clickSeq, setClickSeq] = useState(0);

  const { scrollYProgress } = useScroll({
    target: containerRef,
    offset: ['start start', 'end end'],
  });

  // Volumetric studio spotlight drift & sheen sweep
  const spotX = useTransform(scrollYProgress, [0, 1], ['-4%', '6%']);
  const spotOpacity = useTransform(scrollYProgress, [0, 0.25, 0.85, 1], [0.72, 1, 0.94, 0.65]);
  const sheenX = useTransform(scrollYProgress, [0.16, 0.85], ['-45%', '120%']);

  // Headline sits RAZOR SHARP over the flat wireframe (0.20–0.32), then lifts smoothly out
  const headY = useTransform(scrollYProgress, [0.28, 0.45], [0, -64]);
  const headOpacity = useTransform(scrollYProgress, [0.3, 0.44], [1, 0]);

  // Outer 3D liquid-glass slab tilts upright from lying flat backward
  const winRotateX = useTransform(scrollYProgress, [0.24, 0.5], [54, 0]);
  const winScale = useTransform(scrollYProgress, [0.24, 0.52], [0.88, 1]);
  const winY = useTransform(scrollYProgress, [0.24, 0.5], [140, 0]);
  const winOpacity = useTransform(scrollYProgress, [0.02, 0.16], [0.65, 1]);

  // Detached 3D left icon rail floats left & docks cleanly into the recessed slot
  const railX = useTransform(scrollYProgress, [0.33, 0.52], [-42, 0]);
  const railY = useTransform(scrollYProgress, [0.33, 0.52], [-18, 0]);
  const railOpacity = useTransform(scrollYProgress, [0.33, 0.48], [0, 1]);
  const railBlur = useTransform(scrollYProgress, [0.33, 0.48], ['blur(8px)', 'blur(0px)']);

  // STRICT monotonic hydration bands (NO sticky boolean mismatch!)
  const topBarRange: [number, number] = [0.38, 0.48];
  const paneHeadRange: [number, number] = [0.46, 0.56];
  const rightHeadRange: [number, number] = [0.6, 0.7];
  const rightFooterRange: [number, number] = [0.86, 0.96];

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

  const handleSelectRow = (id: string) => {
    setSelectedId(id);
    setClickSeq((c) => c + 1);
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
                      <span className="wm-mono" style={{ color: '#86868e' }}>{r.id}</span>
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
        {/* Velvety jet-black void + crisp upper-right platinum spotlight + micro-dither film grain */}
        <m.div
          className="wm-studio-shaft"
          aria-hidden="true"
          style={{ x: spotX, opacity: spotOpacity }}
        />
        <div className="wm-dither" aria-hidden="true" />

        {/* Razor-clean blur-to-sharp headline */}
        <m.div
          className="wm-pvx-head-float"
          style={{ y: headY, opacity: headOpacity }}
        >
          <h2 className="wm-pv-h">
            {UNVEIL_WORDS.map((word, idx) => (
              <BlurWord
                key={`${word}-${idx}`}
                word={word}
                index={idx}
                total={UNVEIL_WORDS.length}
                progress={scrollYProgress}
              />
            ))}
          </h2>
        </m.div>

        {/* 3D Liquid Glass OS Slab */}
        <div className="wm-os-perspective">
          <m.div
            className="wm-os-window wm-liquid-shell"
            style={{
              rotateX: winRotateX,
              scale: winScale,
              y: winY,
              opacity: winOpacity,
              transformOrigin: '50% 62%',
            }}
          >
            {/* Dynamic optical Fresnel rim + specular top corner catches */}
            <span className="wm-liquid-rim" aria-hidden="true" />
            <span className="wm-corner-catch wm-catch-l" aria-hidden="true" />
            <span className="wm-corner-catch wm-catch-r" aria-hidden="true" />
            <m.span
              className="wm-glass-sweep"
              aria-hidden="true"
              style={{ x: sheenX }}
            />

            {/* Detached 3D Left Rail gliding & docking into its recessed glass slot */}
            <m.div
              className="wm-os-rail"
              style={{
                x: railX,
                y: railY,
                opacity: railOpacity,
                filter: railBlur,
              }}
            >
              <div className="wm-os-rail-inner">
                <div style={{ marginBottom: '6px' }}>
                  <WatchmanMark size={22} tone="dark" />
                </div>
                {[Activity, SlidersHorizontal, FileCode2, Shield, Server, GitBranch, Terminal].map((Icon, i) => (
                  <span key={i} className={`wm-os-ri${i === 3 ? ' on' : ''}`} aria-hidden="true">
                    <Icon size={14} strokeWidth={1.6} />
                  </span>
                ))}
                <div className="wm-os-rail-sep" aria-hidden="true" />
                {['CC', 'CU', 'MC', 'PY'].map((code) => (
                  <span key={code} className="wm-os-agent" aria-hidden="true">{code}</span>
                ))}
              </div>
            </m.div>

            {/* Inner Frosted Glass Partition Shell (crisp wireframe visible even when flat!) */}
            <div className="wm-os-main">
              <div className="wm-os-top-frame">
                <HydratedBlock progress={scrollYProgress} range={topBarRange} className="wm-os-top">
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
                </HydratedBlock>
              </div>

              <div className="wm-os-split">
                <div className="wm-os-table-pane">
                  <div className="wm-os-head-frame">
                    <HydratedBlock progress={scrollYProgress} range={paneHeadRange} className="wm-os-table-head">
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
                            onClick={() => setFilterMode(tab)}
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
                    </HydratedBlock>
                  </div>

                  {/* Ledger rows strictly tied to scrollProgress — NEVER appear before header! */}
                  <div className="wm-os-rows">
                    {visibleRows.map((row, idx) => {
                      const isSel = row.id === activeRow.id;
                      const start = 0.52 + idx * 0.025;
                      const end = Math.min(0.8, start + 0.1);
                      return (
                        <HydratedLedgerRow
                          key={row.id}
                          row={row}
                          selected={isSel}
                          progress={scrollYProgress}
                          range={[start, end]}
                          onSelect={() => handleSelectRow(row.id)}
                        />
                      );
                    })}
                  </div>
                </div>

                <div className="wm-os-detail-pane">
                  <HydratedBlock progress={scrollYProgress} range={rightHeadRange} className="wm-os-detail-head">
                    <div className="wm-os-detail-meta">
                      <span className="wm-mono" style={{ color: '#8f8f98' }}>{activeRow.id}</span>
                      <span className={`wm-sp ${activeRow.status === 'Blocked' ? 'solid' : activeRow.status === 'Waiting' ? 'ring' : 'quiet'}`}>
                        {activeRow.status}
                      </span>
                      <span className="wm-acc">{activeRow.agent}</span>
                      <Maximize2 size={12} strokeWidth={1.6} style={{ marginLeft: 'auto', color: '#6e6e77' }} aria-hidden="true" />
                    </div>
                    <h3 className="wm-os-detail-title">{activeRow.title}</h3>
                  </HydratedBlock>

                  <div className="wm-os-steps">
                    <AnimatePresence mode="wait" initial={false}>
                      <m.div
                        key={`${activeRow.id}-${clickSeq}`}
                        className="wm-os-steps-inner"
                        initial={{ opacity: clickSeq > 0 ? 0.3 : 1 }}
                        animate={{ opacity: 1 }}
                        exit={{ opacity: 0 }}
                        transition={{ duration: 0.14 }}
                      >
                        {activeRow.steps.map((step, i) => {
                          const Icon = STEP_ICONS[i % STEP_ICONS.length] ?? ShieldCheck;
                          const sStart = 0.65 + i * 0.036;
                          const sEnd = Math.min(0.92, sStart + 0.1);
                          return (
                            <HydratedStepCard
                              key={step.title}
                              step={step}
                              index={i}
                              Icon={Icon}
                              progress={scrollYProgress}
                              range={[sStart, sEnd]}
                              replayOnClick={clickSeq > 0}
                            />
                          );
                        })}
                      </m.div>
                    </AnimatePresence>
                  </div>

                  <HydratedBlock progress={scrollYProgress} range={rightFooterRange} className="wm-os-detail-foot">
                    <span className={`wm-sp ${activeRow.status === 'Blocked' ? 'solid' : activeRow.status === 'Waiting' ? 'ring' : 'quiet'}`}>
                      {activeRow.status === 'Blocked' ? (
                        <ShieldX size={11} strokeWidth={2} />
                      ) : activeRow.status === 'Waiting' ? (
                        <ShieldAlert size={11} strokeWidth={2} />
                      ) : (
                        <CheckCircle2 size={11} strokeWidth={2} />
                      )}
                      {activeRow.status}
                    </span>
                    <span style={{ fontSize: '12px', color: '#8f8f98' }}>{activeRow.footerNote}</span>
                  </HydratedBlock>
                </div>
              </div>
            </div>
          </m.div>
        </div>
      </div>
    </section>
  );
}

function HydratedLedgerRow({
  row,
  selected,
  progress,
  range,
  onSelect,
}: {
  row: LedgerRow;
  selected: boolean;
  progress: MotionValue<number>;
  range: [number, number];
  onSelect: () => void;
}) {
  const opacity = useTransform(progress, range, [0, 1]);
  const filter = useTransform(progress, range, ['blur(6px)', 'blur(0px)']);
  const y = useTransform(progress, range, [6, 0]);

  return (
    <m.button
      type="button"
      className={`wm-os-row${selected ? ' is-sel' : ''}`}
      style={{ opacity, filter, y }}
      onClick={onSelect}
    >
      <span className="wm-os-chk" aria-hidden="true" />
      <span className="wm-mono wm-os-id">{row.id}</span>
      <span className="wm-os-row-t">{row.title}</span>
      <span className={`wm-sp ${row.status === 'Blocked' ? 'solid' : row.status === 'Waiting' ? 'ring' : 'quiet'}`}>
        {row.status}
      </span>
      <span className="wm-os-date">{row.date}</span>
    </m.button>
  );
}

function HydratedStepCard({
  step,
  index,
  Icon,
  progress,
  range,
  replayOnClick,
}: {
  step: CheckStep;
  index: number;
  Icon: typeof Shield;
  progress: MotionValue<number>;
  range: [number, number];
  replayOnClick: boolean;
}) {
  const opacity = useTransform(progress, range, [0, 1]);
  const filter = useTransform(progress, range, ['blur(8px)', 'blur(0px)']);
  const y = useTransform(progress, range, [8, 0]);

  if (replayOnClick) {
    return (
      <m.div
        className="wm-step-card"
        initial={{ opacity: 0, y: 8, filter: 'blur(6px)' }}
        animate={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
        transition={{ duration: 0.34, delay: index * 0.055, ease: [0.22, 1, 0.36, 1] }}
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
      </m.div>
    );
  }

  return (
    <m.div
      className="wm-step-card"
      style={{ opacity, filter, y }}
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
    </m.div>
  );
}
