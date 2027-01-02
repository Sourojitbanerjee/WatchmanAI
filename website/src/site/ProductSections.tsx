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
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Terminal,
} from 'lucide-react';
import { useCopyToClipboard } from '../hooks/useCopyToClipboard';
import { ECOSYSTEM_TOOLS, INSTALL_COMMANDS, PROOF_STATS } from './data';

const TOOL_ICONS = [
  Terminal,
  Code2,
  Monitor,
  Layers,
  PlugZap,
  Bot,
  Cpu,
  Shield,
  Monitor,
  Box,
  Server,
  GitBranch,
  Activity,
] as const;

export function TrustStrip() {
  return (
    <section className="wm-marquee-band" aria-label="Compatible agents and environments">
      <div className="wm-wrap">
        <p className="wm-marquee-label">Built for the agents, editors, and cloud stacks you already run</p>
      </div>
      <div className="wm-marquee-vp">
        <div className="wm-marquee-track">
          {[0, 1].map((copyIdx) => (
            <ul key={copyIdx} className="wm-marquee-group" aria-hidden={copyIdx === 1 ? true : undefined}>
              {ECOSYSTEM_TOOLS.map((name, i) => {
                const Icon = TOOL_ICONS[i % TOOL_ICONS.length] ?? Shield;
                return (
                  <li key={`${copyIdx}-${name}`} className="wm-marquee-item">
                    <Icon size={15} strokeWidth={1.6} aria-hidden="true" />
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

/* Scroll-linked word reveal matching modern editorial unveil bands */
const UNVEIL_WORDS =
  'Meet Watchman, the complete security boundary for autonomous agents.'.split(' ');

function RevealWord({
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
  const start = index / (total * 1.15);
  const end = Math.min(1, start + 0.16);
  const opacity = useTransform(progress, [start, end], [0.22, 1]);
  return (
    <m.span style={{ opacity, display: 'inline-block', marginRight: '0.26em' }}>
      {word}
    </m.span>
  );
}

export function ProductUnveil() {
  const ref = useRef<HTMLElement>(null);
  const { scrollYProgress } = useScroll({
    target: ref,
    offset: ['start 0.85', 'center 0.45'],
  });

  return (
    <section id="product" ref={ref} className="wm-unveil" aria-label="Product overview">
      <div className="wm-wrap">
        <p className="wm-eyebrow" style={{ marginBottom: '20px' }}>
          One Go binary · 5 direct dependencies
        </p>
        <h2 className="wm-unveil-text">
          {UNVEIL_WORDS.map((word, idx) => (
            <RevealWord
              key={`${word}-${idx}`}
              word={word}
              index={idx}
              total={UNVEIL_WORDS.length}
              progress={scrollYProgress}
            />
          ))}
        </h2>

        <dl className="wm-unveil-metrics" aria-label="Verified benchmark metrics">
          {PROOF_STATS.map((s) => (
            <div key={s.label}>
              <dt className="wm-metric-lbl">{s.label}</dt>
              <dd className="wm-metric-val" style={{ order: -1 }}>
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
  { rank: '1', name: 'KILL_SWITCH', note: 'Immediate teardown' },
  { rank: '2', name: 'CONTAIN', note: 'Session isolated' },
  { rank: '3', name: 'BLOCK', note: 'Denied before dial', active: true },
  { rank: '4', name: 'REQUIRE_APPROVAL', note: 'Held for human' },
  { rank: '5', name: 'WARN', note: 'Allowed + alerted' },
  { rank: '6', name: 'ALLOW', note: 'Signed & forwarded' },
] as const;

export function PinnedWorkflows() {
  const [approval, setApproval] = useState<'pending' | 'approved' | 'denied'>('pending');
  const [tampered, setTampered] = useState(false);

  return (
    <section id="workflows" className="wm-pinned" aria-labelledby="workflows-heading">
      <div className="wm-wrap">
        <div className="wm-pinned-head">
          <span className="wm-eyebrow">How Watchman protects every step</span>
          <h2 id="workflows-heading" className="wm-h2">
            Inspect, block, approve, and prove.
          </h2>
          <p className="wm-lead">
            Every outbound call and tool action runs through four deterministic stages before it can touch your files, secrets, or network.
          </p>
        </div>

        {/* Row 01: Secret & Archive Scanning */}
        <article className="wm-row">
          <div className="wm-row-copy">
            <span className="wm-row-idx">01 · Inspection</span>
            <h3>Catch secrets even inside nested archives</h3>
            <p>
              Attackers and confused agents hide credentials inside base64, hex, Unicode tags, or compressed files. Watchman decodes and peels layers under strict depth and byte budgets before scanning.
            </p>
            <ul className="wm-row-bullets">
              <li><Check size={15} strokeWidth={2} />Peels gzip, zlib, bzip2, zip, and tar automatically</li>
              <li><Check size={15} strokeWidth={2} />Fails closed on encrypted ZIPs, zstd, xz, 7z, and rar</li>
              <li><Check size={15} strokeWidth={2} />Detects API keys, canary tokens, and entropy spikes</li>
            </ul>
          </div>

          <div className="wm-mock-card" aria-label="Archive peeling preview">
            <div className="wm-mock-head">
              <span className="wm-mock-title">Payload peeling pipeline</span>
              <span className="wm-badge bad">
                <ShieldX size={12} strokeWidth={1.8} /> dlp_match
              </span>
            </div>
            <div className="wm-peel-stack">
              <div className="wm-peel-layer">
                <span>Layer 0 · raw HTTP body</span>
                <span>base64 (2.4 KB)</span>
              </div>
              <div className="wm-peel-layer">
                <span>Layer 1 · decoded stream</span>
                <span>gzip magic 1f 8b</span>
              </div>
              <div className="wm-peel-layer">
                <span>Layer 2 · extracted entry</span>
                <span>tar · .env.prod</span>
              </div>
              <div className="wm-peel-layer hit">
                <span>Layer 3 · scanner match</span>
                <span>API key redacted</span>
              </div>
            </div>
          </div>
        </article>

        {/* Row 02: Deterministic Policy Precedence */}
        <article className="wm-row">
          <div className="wm-row-copy">
            <span className="wm-row-idx">02 · Policy engine</span>
            <h3>Unbreakable safety rules that cannot be overridden</h3>
            <p>
              Detection heuristics stay separate from deterministic YAML policy decisions. Core protections—like cloud metadata SSRF blocks and DNS IP pinning—stay active even when enforce mode is turned down.
            </p>
            <ul className="wm-row-bullets">
              <li><Check size={15} strokeWidth={2} />Fixed six-level decision precedence</li>
              <li><Check size={15} strokeWidth={2} />Strict egress_proxy chaining with zero direct fallback</li>
              <li><Check size={15} strokeWidth={2} />Bidirectional MCP and A2A message inspection</li>
            </ul>
          </div>

          <div className="wm-mock-card" aria-label="Decision precedence ladder">
            <div className="wm-mock-head">
              <span className="wm-mock-title">Deterministic precedence order</span>
              <span className="wm-badge blue">Safety floor on</span>
            </div>
            <div className="wm-peel-stack" style={{ gap: '4px' }}>
              {PRECEDENCE.map((row) => (
                <div
                  key={row.name}
                  className={`wm-prec-row${'active' in row && row.active ? ' active' : ''}`}
                >
                  <span>
                    {row.rank}. {row.name}
                  </span>
                  <span>{row.note}</span>
                </div>
              ))}
            </div>
          </div>
        </article>

        {/* Row 03: Human-in-the-loop Approvals */}
        <article className="wm-row">
          <div className="wm-row-copy">
            <span className="wm-row-idx">03 · Human approval</span>
            <h3>Approve only the actions that actually matter</h3>
            <p>
              Routine docs lookups pass automatically. Risky tool calls—like editing config files, running deploys, or touching external endpoints—pause until a human grants or denies them.
            </p>
            <ul className="wm-row-bullets">
              <li><Check size={15} strokeWidth={2} />Try clicking Approve or Deny in the preview card</li>
              <li><Check size={15} strokeWidth={2} />Single-use grants reject replay and parameter drift</li>
              <li><Check size={15} strokeWidth={2} />Runaway loops trip the budget circuit breaker</li>
            </ul>
          </div>

          <div className="wm-mock-card" aria-label="Interactive approval preview">
            <div className="wm-mock-head">
              <span className="wm-mock-title">Tool request held: deploy_service</span>
              <span
                className={`wm-badge ${
                  approval === 'approved' ? 'ok' : approval === 'denied' ? 'bad' : 'warn'
                }`}
              >
                {approval === 'approved'
                  ? 'APPROVED · GRANTED'
                  : approval === 'denied'
                    ? 'DENIED · DROPPED'
                    : 'HELD · REQUIRE_APPROVAL'}
              </span>
            </div>
            <pre className="wm-wb-code" style={{ margin: 0 }}>
              <code>
                <span className="k">tool:</span> deploy_service{'\n'}
                <span className="k">env:</span> production{'\n'}
                <span className="k">reason:</span> policy requires human sign-off
              </code>
            </pre>
            <div className="wm-approval-actions">
              <button
                type="button"
                className="wm-btn wm-btn-sm wm-btn-blue-solid"
                onClick={() => setApproval('approved')}
              >
                <ShieldCheck size={14} strokeWidth={1.8} /> Approve once
              </button>
              <button
                type="button"
                className="wm-btn wm-btn-sm wm-btn-light"
                onClick={() => setApproval('denied')}
              >
                <ShieldAlert size={14} strokeWidth={1.8} /> Deny call
              </button>
              {approval !== 'pending' && (
                <button
                  type="button"
                  className="wm-btn wm-btn-sm wm-btn-light"
                  onClick={() => setApproval('pending')}
                >
                  Reset
                </button>
              )}
            </div>
          </div>
        </article>

        {/* Row 04: Tamper-Evident Merkle Chain */}
        <article className="wm-row">
          <div className="wm-row-copy">
            <span className="wm-row-idx">04 · Signed evidence</span>
            <h3>Tamper-evident receipts you can verify offline</h3>
            <p>
              Every decision is chained with SHA-256 and SHA3-256 Merkle proofs and dual-signed under Ed25519 plus pure-Go FIPS 205 SLH-DSA-SHAKE-128f. Verify records via CLI or WebAssembly with zero cloud calls.
            </p>
            <ul className="wm-row-bullets">
              <li><Check size={15} strokeWidth={2} />Strict AND verification: either broken signature fails</li>
              <li><Check size={15} strokeWidth={2} />RFC 9162 inclusion and append-only consistency proofs</li>
              <li><Check size={15} strokeWidth={2} />Self-contained offline HTML reports & live viewer</li>
            </ul>
          </div>

          <div className="wm-mock-card" aria-label="Interactive Merkle chain tamper check">
            <div className="wm-mock-head">
              <span className="wm-mock-title">RFC 9162 receipt chain (illustrative)</span>
              <span className={`wm-badge ${tampered ? 'bad' : 'ok'}`}>
                {tampered ? 'INVALID · HASH MISMATCH' : 'VALID · CHAIN INTACT'}
              </span>
            </div>
            <div className="wm-chain-list">
              <div className="wm-chain-node">
                <span>seq 01 · search() · allow</span>
                <span>h: 9a4f…c102</span>
              </div>
              <div className={`wm-chain-node${tampered ? ' tampered' : ''}`}>
                <span>
                  seq 02 · {tampered ? 'search() · modified' : 'fetch_docs() · allow'}
                </span>
                <span>{tampered ? 'h: FAIL (bit flipped)' : 'h: 4d18…e7b9'}</span>
              </div>
              <div className={`wm-chain-node${tampered ? ' tampered' : ''}`}>
                <span>seq 03 · send_secret() · block</span>
                <span>{tampered ? 'prev mismatch' : 'prev: 4d18…e7b9'}</span>
              </div>
            </div>
            <div>
              <button
                type="button"
                className="wm-btn wm-btn-sm wm-btn-light"
                onClick={() => setTampered((v) => !v)}
              >
                {tampered ? 'Restore original byte' : 'Simulate 1-byte tamper'}
              </button>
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
  const activeInstall =
    INSTALL_COMMANDS.find((c) => c.id === installId) ?? defaultInstall;

  return (
    <section id="features" className="wm-bento-band" aria-labelledby="features-heading">
      <div className="wm-wrap">
        <span className="wm-eyebrow">Platform capabilities</span>
        <h2 id="features-heading" className="wm-h2" style={{ marginTop: '12px' }}>
          Everything required to run agents safely.
        </h2>
        <p className="wm-lead" style={{ marginTop: '12px' }}>
          No plugins to stitch together, no split enterprise license. Every control ships inside the Apache-2.0 repository.
        </p>

        <div className="wm-bento-grid">
          <article className="wm-bcard wide">
            <span className="wm-bcard-icon"><PlugZap size={18} strokeWidth={1.7} /></span>
            <h3>One binary across every transport</h3>
            <p>
              Mediate outbound HTTP, HTTPS CONNECT, WebSocket, SSE, MCP (stdio, Streamable HTTP, WebSocket), and A2A traffic—plus a dedicated POST /api/v1/scan endpoint for CI and evaluation planes.
            </p>
            <div className="wm-bcard-visual wm-pill-cloud">
              {['HTTP /fetch', 'Forward proxy', 'CONNECT', 'TLS MITM (opt-in)', 'WebSocket', 'SSE', 'MCP stdio', 'MCP HTTP', 'MCP WS', 'A2A', 'Scan API'].map((p, idx) => (
                <span key={p} className={`wm-mini-pill${idx < 3 || idx === 6 ? ' on' : ''}`}>
                  {p}
                </span>
              ))}
            </div>
          </article>

          <article className="wm-bcard">
            <span className="wm-bcard-icon"><Lock size={18} strokeWidth={1.7} /></span>
            <h3>OS-level sandboxing</h3>
            <p>
              Confine files and sockets before execve using Landlock ABI v1–v4 and seccomp-BPF on Linux, Seatbelt on macOS, or Job Objects on Windows.
            </p>
            <div className="wm-bcard-visual wm-pill-cloud">
              {['Landlock', 'seccomp-BPF', 'CLONE_NEWNET', 'Seatbelt', 'JobObject'].map((x) => (
                <span key={x} className="wm-mini-pill">{x}</span>
              ))}
            </div>
          </article>

          <article className="wm-bcard">
            <span className="wm-bcard-icon"><Gauge size={18} strokeWidth={1.7} /></span>
            <h3>Spending & loop caps</h3>
            <p>
              Prevent runaway agents from draining API budgets with per-session request limits, token ceilings, and automatic loop circuit breakers.
            </p>
            <div className="wm-bcard-visual">
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: 'var(--w-muted)', fontFamily: 'var(--font-code)' }}>
                <span>Session cap</span>
                <span>68% of budget</span>
              </div>
              <div className="wm-meter"><span /></div>
            </div>
          </article>

          <article className="wm-bcard">
            <span className="wm-bcard-icon"><Archive size={18} strokeWidth={1.7} /></span>
            <h3>Behavioral contracts</h3>
            <p>
              Learn approved tool schemas, lock them with signed manifests, and auto-escalate tainted inputs before they chain into risky actions.
            </p>
            <div className="wm-bcard-visual wm-pill-cloud">
              <span className="wm-mini-pill on">watchman contract</span>
              <span className="wm-mini-pill">mcp integrity</span>
            </div>
          </article>

          <article className="wm-bcard">
            <span className="wm-bcard-icon"><FileCheck2 size={18} strokeWidth={1.7} /></span>
            <h3>Native telemetry</h3>
            <p>
              Export structured alerts and metrics natively to OpenTelemetry OTLP/HTTP JSON, Prometheus, RFC 5424 Syslog, Splunk HEC, or Elastic.
            </p>
            <div className="wm-bcard-visual wm-pill-cloud">
              {['OTLP/HTTP', 'Prometheus', 'Syslog', 'Splunk', 'Elastic'].map((s) => (
                <span key={s} className="wm-mini-pill">{s}</span>
              ))}
            </div>
          </article>

          <article className="wm-bcard half">
            <span className="wm-bcard-icon"><ShieldCheck size={18} strokeWidth={1.7} /></span>
            <h3>Deploy in one command</h3>
            <p>
              Launch Claude Code or Python agents inside an ephemeral local firewall, install with Go 1.26+, pull a signed archive, or run the non-root container.
            </p>
            <div className="wm-bcard-visual">
              <div className="wm-install-tabs" role="tablist" aria-label="Quick install methods">
                {INSTALL_COMMANDS.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    role="tab"
                    aria-selected={c.id === activeInstall.id}
                    className={`wm-install-tab${c.id === activeInstall.id ? ' is-active' : ''}`}
                    onClick={() => setInstallId(c.id)}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
              <div className="wm-dark-cmd">
                <code>{activeInstall.cmd}</code>
                <button type="button" onClick={() => void copy(activeInstall.cmd)}>
                  {status === 'copied' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          </article>

          <article className="wm-bcard half">
            <span className="wm-bcard-icon"><Terminal size={18} strokeWidth={1.7} /></span>
            <h3>Built to audit in an afternoon</h3>
            <p>
              Written in Go 1.26 with only 5 direct module dependencies, zero proprietary cryptography, and pure Apache-2.0 licensing from proxy to verifier.
            </p>
            <div className="wm-bcard-visual" style={{ display: 'flex', gap: '16px', flexWrap: 'wrap', fontFamily: 'var(--font-code)', fontSize: '12.5px', color: 'var(--w-ink)' }}>
              <span>Go 1.26</span>
              <span>·</span>
              <span>5 direct deps</span>
              <span>·</span>
              <span>Apache-2.0</span>
              <span>·</span>
              <span>WASM verifier</span>
            </div>
          </article>
        </div>
      </div>
    </section>
  );
}
