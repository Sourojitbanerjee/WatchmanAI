import { useCallback, useRef, useState, type PointerEvent } from 'react';
import {
  Activity,
  ArrowUpRight,
  Bot,
  Box,
  Check,
  Code2,
  Cpu,
  Gauge,
  GitBranch,
  Layers,
  Lock,
  Monitor,
  PlugZap,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import { useCopyToClipboard } from '../hooks/useCopyToClipboard';
import { ECOSYSTEM_TOOLS, INSTALL_COMMANDS, REPO_URL } from './data';
export { AnimatedBenchmarkStrip, ProductUnveil } from './ShowcaseStage';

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
            <h2>Find secrets tucked inside nested archives</h2>
            <p>
              People and confused agents hide keys inside base64, hex, invisible Unicode, or zipped files. Watchman unpacks each layer within strict depth and size limits before running DLP checks.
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
            <h2>Safety rules your agent can&apos;t switch off</h2>
            <p>
              Pattern checks stay separate from your YAML rules. Cloud metadata SSRF blocks, DNS IP pinning, and malformed-request denials stay on even if you relax enforce mode.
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
                <span style={{ fontWeight: 500 }}>
                  <span style={{ color: '#737373', marginRight: '16px', fontVariantNumeric: 'tabular-nums' }}>{r.rank}</span>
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
            <h2>Approve only the calls that matter</h2>
            <p>
              Everyday searches go right through. High-impact tool calls wait for a one-time approval that rejects replays and changed arguments, while runaway loops hit the budget breaker.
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
            <h2>Check every action offline, anytime</h2>
            <p>
              Actions are hash-chained with RFC 9162 dual-hash Merkle proofs (SHA-256 + SHA3-256) and signed with Ed25519 plus pure-Go FIPS 205 SLH-DSA-SHAKE-128f. Verify records via CLI or WebAssembly with no cloud calls.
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
  const gridRef = useRef<HTMLDivElement>(null);
  const rafRef = useRef(0);

  // Single-listener pointer glow updating CSS vars on each cell (zero re-renders)
  const onPointerMove = useCallback((e: PointerEvent<HTMLDivElement>) => {
    const grid = gridRef.current;
    if (!grid) return;
    const clientX = e.clientX;
    const clientY = e.clientY;
    if (rafRef.current) return;
    rafRef.current = window.requestAnimationFrame(() => {
      rafRef.current = 0;
      const cells = grid.querySelectorAll<HTMLElement>('.wm-bento-card');
      for (const cell of cells) {
        const rect = cell.getBoundingClientRect();
        cell.style.setProperty('--mx', `${(clientX - rect.left).toFixed(1)}px`);
        cell.style.setProperty('--my', `${(clientY - rect.top).toFixed(1)}px`);
      }
    });
  }, []);

  return (
    <section id="features" className="wm-grid-band" aria-labelledby="features-h">
      <div className="wm-ambient-hero" aria-hidden="true">
        <div className="wm-light-rim" />
        <div className="wm-bento-ambient" />
        <div className="wm-dither" />
      </div>
      <div className="wm-wrap">
        <div className="wm-grid-head">
          <span className="wm-kicker">Architecture</span>
          <h2 id="features-h">One small binary. Nothing extra to run.</h2>
          <p>Every layer ships in Go 1.26 under Apache-2.0 with zero split license.</p>
        </div>

        <div
          ref={gridRef}
          className="wm-bento"
          onPointerMove={onPointerMove}
        >
          {/* 1. Primary Install (span 7) */}
          <article id="install" className="wm-bento-card span-7">
            <span className="wm-edge-glow" aria-hidden="true" />
            <div className="wm-bento-top">
              <span className="wm-cell-k"><Terminal size={14} strokeWidth={1.6} /> Install</span>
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
            </div>
            <h3>Start in under a minute</h3>
            <p>Wrap Claude Code directly, install with Go, or pull a signed release binary.</p>
            <div className="wm-cell-foot">
              <div className="wm-code-strip">
                <code>{activeInstall.cmd}</code>
                <button type="button" onClick={() => void copy(activeInstall.cmd)}>
                  {status === 'copied' ? <Check size={12} strokeWidth={2} /> : 'Copy'}
                </button>
              </div>
            </div>
          </article>

          {/* 2. Latency Hero Stat (span 5) */}
          <article className="wm-bento-card span-5 wm-bento-stat-card">
            <span className="wm-edge-glow" aria-hidden="true" />
            <span className="wm-cell-k"><Activity size={14} strokeWidth={1.6} /> Scanner speed</span>
            <div className="wm-bento-num">14 µs</div>
            <p className="wm-cell-foot">
              Median check time. 37 / 37 offline attacks blocked with 0 / 13 false positives.
            </p>
          </article>

          {/* 3. Transports (span 4) */}
          <article className="wm-bento-card span-4">
            <span className="wm-edge-glow" aria-hidden="true" />
            <span className="wm-cell-k"><PlugZap size={14} strokeWidth={1.6} /> Transports</span>
            <h3>Every agent path</h3>
            <p>HTTP, WebSocket, SSE, two-way MCP, and A2A in one local proxy.</p>
            <span className="wm-bento-meta wm-cell-foot">POST /api/v1/scan</span>
          </article>

          {/* 4. Sandboxing (span 4) */}
          <article className="wm-bento-card span-4">
            <span className="wm-edge-glow" aria-hidden="true" />
            <span className="wm-cell-k"><Lock size={14} strokeWidth={1.6} /> Isolation</span>
            <h3>OS sandboxing</h3>
            <p>Confine files and sockets before execve across Linux, macOS, and Windows.</p>
            <span className="wm-bento-meta wm-cell-foot">Landlock · seccomp · Seatbelt · JobObject</span>
          </article>

          {/* 5. Budgets (span 4) */}
          <article className="wm-bento-card span-4">
            <span className="wm-edge-glow" aria-hidden="true" />
            <span className="wm-cell-k"><Gauge size={14} strokeWidth={1.6} /> Controls</span>
            <h3>Spending caps</h3>
            <p>Pause runaway tool loops before they drain API credits.</p>
            <div className="wm-cell-foot">
              <div className="wm-bento-meter-row">
                <span className="wm-bento-meta">Session cap</span>
                <span className="wm-bento-meta" style={{ color: '#f5f5f5' }}>68%</span>
              </div>
              <div className="wm-bar-track"><span className="wm-bar-fill" /></div>
            </div>
          </article>

          {/* 6. Minimal Footer Spec Strip (span 12) */}
          <article className="wm-bento-card span-12 wm-bento-strip">
            <span className="wm-edge-glow" aria-hidden="true" />
            <div className="wm-bento-facts">
              <span>Apache-2.0</span>
              <span aria-hidden="true">·</span>
              <span>Go 1.26</span>
              <span aria-hidden="true">·</span>
              <span>5 direct deps</span>
              <span aria-hidden="true">·</span>
              <span>WASM verifier</span>
              <span aria-hidden="true">·</span>
              <span>OTLP / SIEM ready</span>
            </div>
            <a
              href={REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="wm-bento-link"
            >
              <span>Inspect source</span>
              <ArrowUpRight size={14} strokeWidth={1.7} aria-hidden="true" />
            </a>
          </article>
        </div>
      </div>
    </section>
  );
}
