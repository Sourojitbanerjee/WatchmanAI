import { useRef, useState } from 'react';
import { m, useScroll, useTransform, type MotionValue } from 'motion/react';
import {
  Activity,
  Archive,
  Bot,
  Box,
  Check,
  Code2,
  Cpu,
  FileCheck2,
  Gauge,
  GitBranch,
  Layers,
  Lock,
  Monitor,
  PlugZap,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { useCopyToClipboard } from '../hooks/useCopyToClipboard';
import { ECOSYSTEM_TOOLS, INSTALL_COMMANDS, PROOF_STATS } from './data';

const TOOL_ICONS = [
  Terminal, Code2, Monitor, Layers, PlugZap, Bot, Cpu, Shield, Monitor, Box, Server, GitBranch, Activity,
] as const;

export function TrustStrip() {
  return (
    <section className="wm-marquee" aria-label="Compatible agents and environments">
      <div className="wm-marquee-vp">
        <div className="wm-marquee-track">
          {[0, 1].map((dup) => (
            <ul key={dup} className="wm-marquee-group" aria-hidden={dup === 1 ? true : undefined}>
              {ECOSYSTEM_TOOLS.map((name, i) => {
                const Icon = TOOL_ICONS[i % TOOL_ICONS.length] ?? Shield;
                return (
                  <li key={`${dup}-${name}`} className="wm-marquee-item">
                    <Icon size={14} strokeWidth={1.6} aria-hidden="true" />
                    <span>{name}</span>
                  </li>
                );
              })}
            </ul>
          ))}
        </div>
      </div>
    </section>
  );
}

/* Sticky Blur-to-Sharp Word Reveal */
const UNVEIL_WORDS =
  'Meet Watchman, the complete security boundary for autonomous agents.'.split(' ');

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
  const start = (index / total) * 0.62;
  const end = Math.min(1, start + 0.22);
  const opacity = useTransform(progress, [start, end], [0.16, 1]);
  const y = useTransform(progress, [start, end], [14, 0]);
  const filter = useTransform(progress, [start, end], ['blur(6px)', 'blur(0px)']);

  return (
    <m.span className="wm-hw" style={{ opacity, y, filter }}>
      {word}
    </m.span>
  );
}

export function ProductUnveil() {
  const ref = useRef<HTMLElement>(null);
  const { scrollYProgress } = useScroll({
    target: ref,
    offset: ['start end', 'end start'],
  });

  return (
    <section id="product" ref={ref} className="wm-pvx" aria-label="Product overview">
      <div className="wm-pvx-sticky">
        <span className="wm-kicker" style={{ marginBottom: '22px' }}>
          One Go 1.26 binary · 5 direct dependencies · Apache-2.0
        </span>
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

        <dl className="wm-pv-metrics" aria-label="Verified benchmark metrics">
          {PROOF_STATS.map((s) => (
            <div key={s.label} className="wm-pv-metric">
              <dt className="wm-pv-metric-l">{s.label}</dt>
              <dd className="wm-pv-metric-v" style={{ margin: 0, order: -1 }}>
                {s.value}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}

const PRECEDENCE = [
  { rank: '01', name: 'KILL_SWITCH', note: 'Immediate teardown' },
  { rank: '02', name: 'CONTAIN', note: 'Session isolated' },
  { rank: '03', name: 'BLOCK', note: 'Denied before dial', active: true },
  { rank: '04', name: 'REQUIRE_APPROVAL', note: 'Held for human' },
  { rank: '05', name: 'WARN', note: 'Allowed + alerted' },
  { rank: '06', name: 'ALLOW', note: 'Signed & forwarded' },
] as const;

export function PinnedWorkflows() {
  const [approval, setApproval] = useState<'pending' | 'approved' | 'denied'>('pending');
  const [tampered, setTampered] = useState(false);

  return (
    <section id="workflows" className="wm-story" aria-labelledby="workflows-h">
      <div className="wm-wrap">
        <h2 id="workflows-h" className="sr-only">How Watchman protects every request</h2>

        {/* Row 01 */}
        <article className="wm-story-row">
          <div className="wm-story-copy">
            <span className="wm-kicker">01 · Inspection</span>
            <h2>Catch secrets hidden inside nested archives</h2>
            <p>
              Attackers and confused agents conceal credentials inside base64, hex, Unicode tags, or compressed payloads. Watchman decodes and peels layers under strict depth and byte limits before running DLP scans.
            </p>
            <div className="wm-story-meta">
              <span className="wm-sp">gzip / zlib / bzip2 / zip / tar</span>
              <span className="wm-sp ring">fail-closed: 7z, rar, xz</span>
            </div>
          </div>

          <div className="wm-plate" aria-label="Archive peeling trace">
            <div className="wm-dx-top">
              <strong>Archive inspection</strong>
              <span className="wm-sp solid">Blocked</span>
            </div>
            <div className="wm-ln-row">
              <span>Raw request body</span>
              <span className="wm-ln-k">Base64 · 2.4 KB</span>
            </div>
            <div className="wm-ln-row">
              <span>Decoded stream</span>
              <span className="wm-ln-k">gzip container</span>
            </div>
            <div className="wm-ln-row">
              <span>Extracted file</span>
              <span className="wm-ln-k">tar · .env.prod</span>
            </div>
            <div className="wm-ln-row emphasis">
              <span>Scanner match</span>
              <span className="wm-sp solid">API key redacted</span>
            </div>
          </div>
        </article>

        {/* Row 02 */}
        <article className="wm-story-row">
          <div className="wm-story-copy">
            <span className="wm-kicker">02 · Policy engine</span>
            <h2>Unbreakable safety rules that cannot be overridden</h2>
            <p>
              Detection heuristics stay separate from deterministic YAML policy evaluation. Cloud metadata SSRF blocks, DNS IP pinning, and malformed-framing denials stay active even when enforce mode is turned down.
            </p>
            <div className="wm-story-meta">
              <span className="wm-sp ring">egress_proxy strict</span>
              <span className="wm-sp quiet">0 direct fallback</span>
            </div>
          </div>

          <div className="wm-plate" aria-label="Policy precedence ladder">
            <div className="wm-dx-top">
              <strong>Decision precedence</strong>
              <span className="wm-acc">6 levels</span>
            </div>
            {PRECEDENCE.map((r) => (
              <div key={r.name} className={`wm-ln-row${'active' in r && r.active ? ' emphasis' : ''}`}>
                <span style={{ fontFamily: 'var(--font-sans)', fontSize: '13px', fontWeight: 500 }}>
                  <span style={{ color: '#7d7d86', marginRight: '12px', fontVariantNumeric: 'tabular-nums' }}>{r.rank}</span>
                  {r.name.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase())}
                </span>
                <span className="wm-ln-k">{r.note}</span>
              </div>
            ))}
          </div>
        </article>

        {/* Row 03 */}
        <article className="wm-story-row">
          <div className="wm-story-copy">
            <span className="wm-kicker">03 · Human approval</span>
            <h2>Approve only the actions that actually matter</h2>
            <p>
              Routine searches flow straight through. High-impact tool calls pause for a single-use human grant that rejects replay and parameter tampering—while runaway loops trip the Denial-of-Wallet breaker.
            </p>
            <div className="wm-story-meta">
              <button
                type="button"
                className="wm-btn wm-btn-sm wm-btn-primary"
                onClick={() => setApproval('approved')}
              >
                Approve once
              </button>
              <button
                type="button"
                className="wm-btn wm-btn-sm wm-btn-ghost"
                onClick={() => setApproval('denied')}
              >
                Deny call
              </button>
              {approval !== 'pending' && (
                <button
                  type="button"
                  className="wm-btn wm-btn-sm wm-btn-ghost"
                  onClick={() => setApproval('pending')}
                >
                  Reset
                </button>
              )}
            </div>
          </div>

          <div className="wm-plate" aria-label="Interactive approval preview">
            <div className="wm-dx-top">
              <strong>Deploy service approval</strong>
              <span className={`wm-sp ${approval === 'approved' ? 'quiet' : approval === 'denied' ? 'solid' : 'ring'}`}>
                {approval === 'approved' ? 'Approved' : approval === 'denied' ? 'Denied' : 'Waiting'}
              </span>
            </div>
            <div className="wm-ln-row">
              <span>Environment</span>
              <span className="wm-acc">Production</span>
            </div>
            <div className="wm-ln-row">
              <span>Policy rule</span>
              <span className="wm-ln-k">Requires operator sign-off</span>
            </div>
            <div className={`wm-ln-row ${approval === 'approved' ? 'quiet' : approval === 'denied' ? 'emphasis' : ''}`}>
              <span>Status</span>
              <span className="wm-ln-k">
                {approval === 'approved'
                  ? 'Single-use grant verified · dispatched'
                  : approval === 'denied'
                    ? 'Dropped before upstream'
                    : 'Waiting for operator sign-off'}
              </span>
            </div>
          </div>
        </article>

        {/* Row 04 */}
        <article className="wm-story-row">
          <div className="wm-story-copy">
            <span className="wm-kicker">04 · Signed evidence</span>
            <h2>Verify every action offline forever</h2>
            <p>
              Actions are hash-chained with RFC 9162 dual-hash Merkle proofs (SHA-256 + SHA3-256) and signed under Ed25519 plus pure-Go FIPS 205 SLH-DSA-SHAKE-128f. Verify records via CLI or WebAssembly with zero cloud calls.
            </p>
            <div className="wm-story-meta">
              <button
                type="button"
                className="wm-btn wm-btn-sm wm-btn-ghost"
                onClick={() => setTampered((v) => !v)}
              >
                {tampered ? 'Restore original byte' : 'Simulate 1-byte tamper'}
              </button>
            </div>
          </div>

          <div className="wm-plate" aria-label="Merkle receipt chain verification">
            <div className="wm-dx-top">
              <strong>Signed receipt chain</strong>
              <span className={`wm-sp ${tampered ? 'solid' : 'quiet'}`}>
                {tampered ? 'Tampered' : 'Verified'}
              </span>
            </div>
            <div className="wm-ln-row">
              <span>Entry 01 · Search query</span>
              <code className="wm-mono" style={{ color: '#9e9ea7' }}>9a4f…c102</code>
            </div>
            <div className={`wm-ln-row${tampered ? ' emphasis' : ''}`}>
              <span>Entry 02 · {tampered ? 'Modified record' : 'Fetch docs'}</span>
              <span className={`wm-sp ${tampered ? 'solid' : 'quiet'}`}>
                {tampered ? 'Hash mismatch' : '4d18…e7b9'}
              </span>
            </div>
            <div className={`wm-ln-row${tampered ? ' emphasis' : ''}`}>
              <span>Entry 03 · Secret blocked</span>
              <span className="wm-ln-k">{tampered ? 'Chain broken' : 'Links to 4d18…e7b9'}</span>
            </div>
          </div>
        </article>
      </div>
    </section>
  );
}

export function BentoGrid() {
  const defaultInstall = INSTALL_COMMANDS[0];
  const [installId, setInstallId] = useState<(typeof INSTALL_COMMANDS)[number]['id']>(defaultInstall.id);
  const { status, copy } = useCopyToClipboard();
  const activeInstall = INSTALL_COMMANDS.find((c) => c.id === installId) ?? defaultInstall;

  return (
    <section id="features" className="wm-grid-band" aria-labelledby="features-h">
      <div className="wm-wrap">
        <div className="wm-grid-head">
          <span className="wm-kicker">Complete runtime</span>
          <h2 id="features-h">Every layer built into one small binary.</h2>
          <p>Zero sidecars to babysit, zero split enterprise license. Inspect every control in Go under Apache-2.0.</p>
        </div>

        <div className="wm-hair-grid">
          <article className="wm-cell span-8">
            <span className="wm-cell-k"><PlugZap size={14} strokeWidth={1.7} /> Transports</span>
            <h3>HTTP, WebSocket, SSE, MCP, A2A &amp; Scan API</h3>
            <p>
              Mediate every agent transport from one daemon, including bidirectional MCP inspection and a rate-limited POST /api/v1/scan endpoint for CI and evaluation pipelines.
            </p>
            <div className="wm-cell-foot" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
              {['HTTP /fetch', 'Forward proxy', 'CONNECT', 'TLS MITM (opt-in)', 'WebSocket', 'SSE', 'MCP stdio', 'MCP HTTP', 'MCP WS', 'A2A', 'Scan API'].map((p, i) => (
                <span key={p} className={`wm-sp${i < 3 || i === 6 ? ' ring' : ' quiet'}`}>{p}</span>
              ))}
            </div>
          </article>

          <article className="wm-cell">
            <span className="wm-cell-k"><Lock size={14} strokeWidth={1.7} /> Confinement</span>
            <h3>OS-level sandboxing</h3>
            <p>Confine files and sockets before execve across Linux, macOS, and Windows.</p>
            <div className="wm-cell-foot" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
              {['Landlock', 'seccomp-BPF', 'CLONE_NEWNET', 'Seatbelt', 'JobObject'].map((x) => (
                <span key={x} className="wm-acc">{x}</span>
              ))}
            </div>
          </article>

          <article className="wm-cell">
            <span className="wm-cell-k"><Gauge size={14} strokeWidth={1.7} /> Budgets</span>
            <h3>Spending &amp; loop caps</h3>
            <p>Stop runaway tool loops before they drain API credits.</p>
            <div className="wm-cell-foot">
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: 'var(--tx-mu)', fontFamily: 'var(--font-sans)' }}>
                <span>Session budget</span>
                <span className="wm-acc">68%</span>
              </div>
              <div className="wm-bar-track"><span className="wm-bar-fill" /></div>
            </div>
          </article>

          <article className="wm-cell">
            <span className="wm-cell-k"><Archive size={14} strokeWidth={1.7} /> Contracts</span>
            <h3>Learn &amp; lock manifests</h3>
            <p>Sign approved tool schemas and escalate tainted inputs automatically.</p>
            <div className="wm-cell-foot" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
              <span className="wm-sp ring">watchman contract</span>
              <span className="wm-sp quiet">mcp integrity</span>
            </div>
          </article>

          <article className="wm-cell">
            <span className="wm-cell-k"><FileCheck2 size={14} strokeWidth={1.7} /> Telemetry</span>
            <h3>Native OTLP &amp; SIEM sinks</h3>
            <p>Stream structured decisions to OpenTelemetry, Prometheus, Syslog, Splunk, or Elastic.</p>
            <div className="wm-cell-foot" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
              {['OTLP/HTTP', 'Prometheus', 'Syslog', 'Splunk', 'Elastic'].map((s) => (
                <span key={s} className="wm-acc">{s}</span>
              ))}
            </div>
          </article>

          <article className="wm-cell span-6">
            <span className="wm-cell-k"><ShieldCheck size={14} strokeWidth={1.7} /> Install</span>
            <h3>Start in under a minute</h3>
            <p>Wrap Claude Code, install via Go 1.26+, download a signed binary, or run non-root Docker.</p>
            <div className="wm-cell-foot">
              <div className="wm-tabs-inline" role="tablist" aria-label="Install methods">
                {INSTALL_COMMANDS.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    role="tab"
                    aria-selected={c.id === activeInstall.id}
                    className={`wm-tab-i${c.id === activeInstall.id ? ' on' : ''}`}
                    onClick={() => setInstallId(c.id)}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
              <div className="wm-code-strip">
                <code>{activeInstall.cmd}</code>
                <button type="button" onClick={() => void copy(activeInstall.cmd)}>
                  {status === 'copied' ? <Check size={11} strokeWidth={2} /> : 'Copy'}
                </button>
              </div>
            </div>
          </article>

          <article className="wm-cell span-6">
            <span className="wm-cell-k"><Terminal size={14} strokeWidth={1.7} /> Supply chain</span>
            <h3>Minimal dependencies, zero paywall</h3>
            <p>Auditable Go codebase with signed cross-platform archives, CycloneDX 1.6 SBOMs, Helm chart, and browser WASM verifier.</p>
            <div className="wm-cell-foot" style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
              <span className="wm-sp solid">Apache-2.0</span>
              <span className="wm-acc">Go 1.26</span>
              <span className="wm-acc">5 direct deps</span>
              <span className="wm-acc">WASM verifier</span>
            </div>
          </article>
        </div>
      </div>
    </section>
  );
}
