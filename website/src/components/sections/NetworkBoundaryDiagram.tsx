import { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import {
  Cpu,
  Globe,
  Lock,
  Network,
  ServerOff,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import type { NetworkModeId, NetworkModeSpec } from '../../data/networkPaths';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import styles from './NetworkBoundaryDiagram.module.css';

interface NetworkBoundaryDiagramProps {
  modes: readonly NetworkModeSpec[];
  activeMode: NetworkModeSpec;
  onModeChange: (id: NetworkModeId) => void;
}

type NodeId = 'agent' | 'proxy' | 'gate' | 'bypass' | 'external' | 'unmediated';

interface NodeDetail {
  readonly label: string;
  readonly pkg: string;
  readonly status: string;
  readonly note: string;
}

interface RailGeometry {
  w: number;
  h: number;
  dividerX: number;
  entry: string;
  mid: string;
  out: string;
  bypassIn: string;
  bypassOut: string;
}

function detailsFor(mode: NetworkModeId): Record<NodeId, NodeDetail> {
  return {
    agent: {
      label: 'Agent / child process',
      pkg: 'internal/process',
      status: mode === 'bypass' ? 'network_mode: inherit (default)' : 'Proxy-configured client',
      note:
        mode === 'bypass'
          ? 'Under default network_mode: inherit, subprocesses can skip HTTP_PROXY and open raw OS sockets directly.'
          : 'Requests routed through HTTP_PROXY, /fetch, WebSocket proxy, or MCP bridges enter Watchman mediation.',
    },
    proxy: {
      label: 'Watchman proxy',
      pkg: 'internal/proxy · internal/scanner',
      status:
        mode === 'tls'
          ? 'MITM optional (local CA)'
          : mode === 'bypass'
            ? 'Unvisited by direct sockets'
            : 'Policy & evidence active',
      note:
        mode === 'tls'
          ? 'Default tls_interception.enabled: false keeps HTTPS payloads opaque. Enabling interception with a local CA scans decrypted HTTP, SSE, and WS traffic.'
          : mode === 'bypass'
            ? 'No kernel driver or eBPF hook exists. Raw TCP, UDP, or Unix sockets never cross the application proxy.'
            : 'Runs URL sanitization, SSRF safety floor, DLP secret redaction, rule evaluation, and emits canonical receipt v2 entries.',
    },
    gate: {
      label: mode === 'tls' ? 'CONNECT tunnel check' : 'Destination gate',
      pkg: 'internal/network · internal/destination',
      status:
        mode === 'tls'
          ? 'SNI + host + port · opaque'
          : mode === 'bypass'
            ? 'Bypassed'
            : 'DialScanSnapshot pinned',
      note:
        mode === 'tls'
          ? 'Emits X-Watchman-Inspection-Scope: opaque_connect and marks payload_inspection=unavailable when TLS interception is off.'
          : mode === 'bypass'
            ? 'Destination validation and DNS pinning only run on proxy-mediated traffic.'
            : 'Validates DNS answers, ignores ambient proxy env vars (Proxy: nil), pins the verified IP inside net.Dialer.Control, and pre-checks 3xx redirects.',
    },
    bypass: {
      label: 'Direct sockets & unsupported transports',
      pkg: 'internal/egress (R-01)',
      status: mode === 'bypass' ? 'Unobserved by proxy' : 'Outside application proxy',
      note:
        'Raw TCP, UDP, Unix domain sockets, DoH/DoT, h2c, and HTTP/3 QUIC skip Watchman. Opt-in sandbox.network_mode: deny enforces Seatbelt or CLONE_NEWNET.',
    },
    external: {
      label: 'External APIs & MCP upstreams',
      pkg: 'Public HTTPS / WSS',
      status:
        mode === 'tls'
          ? 'Cert validated on MITM'
          : mode === 'bypass'
            ? 'Unvisited on raw path'
            : 'Metadata IPs blocked',
      note:
        'Private, loopback, link-local, and cloud metadata IPs are denied before dialing. Untrusted upstream certs emit HTTP 502 tls_validation_failed under interception.',
    },
    unmediated: {
      label: 'Unmediated external host',
      pkg: 'OS firewall / K8s NetworkPolicy',
      status: mode === 'bypass' ? 'Requires OS egress rule' : 'Guarded by host policy',
      note:
        'Pair Watchman with OS firewall rules, container egress policies, or Kubernetes NetworkPolicy to block unproxied outbound connections host-wide.',
    },
  };
}

const BYPASS_CHIPS = ['raw TCP', 'UDP', 'Unix socket', 'DoH / DoT', 'h2c', 'HTTP/3 QUIC'] as const;

export function NetworkBoundaryDiagram({
  modes,
  activeMode,
  onModeChange,
}: NetworkBoundaryDiagramProps) {
  const mode = activeMode.id;
  const isMediated = mode === 'mediated';
  const isTls = mode === 'tls';
  const isBypass = mode === 'bypass';

  const prefersReduced = useReducedMotion();
  const [selectedNode, setSelectedNode] = useState<NodeId | null>(null);
  const [rails, setRails] = useState<RailGeometry | null>(null);

  const stageRef = useRef<HTMLDivElement>(null);
  const agentRef = useRef<HTMLButtonElement>(null);
  const proxyRef = useRef<HTMLButtonElement>(null);
  const gateRef = useRef<HTMLButtonElement>(null);
  const bypassRef = useRef<HTMLButtonElement>(null);
  const externalRef = useRef<HTMLButtonElement>(null);
  const unmediatedRef = useRef<HTMLButtonElement>(null);

  const defaultNode: NodeId = isBypass ? 'bypass' : isTls ? 'gate' : 'proxy';
  const activeNodeId: NodeId = selectedNode ?? defaultNode;
  const nodeInfo = detailsFor(mode)[activeNodeId];

  const measureRails = useCallback(() => {
    const stage = stageRef.current;
    const agent = agentRef.current;
    const proxy = proxyRef.current;
    const gate = gateRef.current;
    const bypass = bypassRef.current;
    const external = externalRef.current;
    const unmediated = unmediatedRef.current;
    if (!stage || !agent || !proxy || !gate || !bypass || !external || !unmediated) return;

    const s = stage.getBoundingClientRect();
    if (s.width < 960) {
      setRails(null);
      return;
    }

    const box = (el: HTMLElement) => {
      const r = el.getBoundingClientRect();
      return {
        x1: r.left - s.left,
        x2: r.right - s.left,
        cy: (r.top + r.bottom) / 2 - s.top,
        y1: r.top - s.top,
        y2: r.bottom - s.top,
      };
    };

    const a = box(agent);
    const p = box(proxy);
    const g = box(gate);
    const b = box(bypass);
    const e = box(external);
    const u = box(unmediated);

    const midInX = (a.x2 + p.x1) / 2;
    const agentOutUpperY = a.cy - 18;
    const agentOutLowerY = a.cy + 18;
    const outMidX = (g.x2 + e.x1) / 2;
    const bypassMidX = (b.x2 + u.x1) / 2;

    setRails({
      w: s.width,
      h: s.height,
      dividerX: (Math.max(g.x2, b.x2) + Math.min(e.x1, u.x1)) / 2,
      entry: `M ${a.x2} ${agentOutUpperY} C ${midInX} ${agentOutUpperY}, ${midInX} ${p.cy}, ${p.x1} ${p.cy}`,
      mid: `M ${p.x2} ${p.cy} L ${g.x1} ${g.cy}`,
      out: `M ${g.x2} ${g.cy} C ${outMidX} ${g.cy}, ${outMidX} ${e.cy}, ${e.x1} ${e.cy}`,
      bypassIn: `M ${a.x2} ${agentOutLowerY} C ${midInX} ${agentOutLowerY}, ${midInX} ${b.cy}, ${b.x1} ${b.cy}`,
      bypassOut: `M ${b.x2} ${b.cy} C ${bypassMidX} ${b.cy}, ${bypassMidX} ${u.cy}, ${u.x1} ${u.cy}`,
    });
  }, []);

  useEffect(() => {
    measureRails();
    const stage = stageRef.current;
    if (!stage) return;
    const ro = new ResizeObserver(measureRails);
    ro.observe(stage);
    window.addEventListener('resize', measureRails, { passive: true });
    if ('fonts' in document) {
      void document.fonts.ready.then(measureRails);
    }
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', measureRails);
    };
  }, [measureRails]);

  const handleModeClick = (id: NetworkModeId) => {
    setSelectedNode(null);
    onModeChange(id);
  };

  const upperDim = isBypass;
  const lowerActive = isBypass;

  return (
    <div className={styles.shell} data-mode={mode}>
      {/* Top glossy glass chrome: live scope header + Apple capsule segmented switcher */}
      <div className={styles.topBar}>
        <div className={styles.scopeReadout}>
          <span
            className={cn(
              styles.scopeDot,
              isMediated && styles.dotMediated,
              isTls && styles.dotTls,
              isBypass && styles.dotBypass,
            )}
            aria-hidden="true"
          />
          <code className={styles.scopeCode}>{activeMode.scopeHeader}</code>
        </div>

        <fieldset className={styles.segmented}>
          <legend className="sr-only">Network mediation view</legend>
          {modes.map((item) => {
            const active = item.id === mode;
            return (
              <button
                key={item.id}
                type="button"
                aria-pressed={active}
                className={cn(styles.segBtn, active && styles.segBtnActive)}
                onClick={() => handleModeClick(item.id)}
              >
                {active && (
                  <m.span
                    layoutId="network-mode-pill"
                    className={styles.segPill}
                    transition={{
                      duration: prefersReduced ? 0 : DURATION.short,
                      ease: EASE_OUT,
                    }}
                  />
                )}
                <span className={styles.segLabel}>{item.label}</span>
              </button>
            );
          })}
        </fieldset>
      </div>

      {/* Architectural optical routing canvas */}
      <div ref={stageRef} className={styles.stageWrap}>
        <div className={styles.ambientGlow} aria-hidden="true" />
        <div className={styles.coordGrid} aria-hidden="true" />

        {/* Aligned column legend row matching topologyGrid tracks */}
        <div className={styles.zoneLegendRow}>
          <span className={styles.zoneTag}>
            <span className={styles.zoneTagTick} aria-hidden="true" />
            Agent host · mediated boundary
          </span>
          <span className={styles.zoneSpacer} aria-hidden="true" />
          <span className={styles.zoneTagRight}>External network</span>
        </div>

        {/* Pixel-locked SVG optical fiber rails measured from actual card rects */}
        {rails && (
          <svg
            className={styles.fiberSvg}
            viewBox={`0 0 ${rails.w} ${rails.h}`}
            width={rails.w}
            height={rails.h}
            aria-hidden="true"
          >
            <line x1={rails.dividerX} y1={14} x2={rails.dividerX} y2={rails.h - 14} className={styles.perimeterDivider} />

            {/* Upper mediated lane */}
            <path d={rails.entry} className={cn(styles.railBase, upperDim && styles.railDim)} />
            <path
              d={rails.entry}
              className={cn(
                styles.railFlow,
                isTls ? styles.railTls : styles.railMediated,
                upperDim && styles.railDim,
              )}
            />

            <path d={rails.mid} className={cn(styles.railBase, upperDim && styles.railDim)} />
            <path
              d={rails.mid}
              className={cn(
                styles.railFlow,
                isTls ? styles.railTls : styles.railMediated,
                upperDim && styles.railDim,
              )}
            />

            <path d={rails.out} className={cn(styles.railBase, upperDim && styles.railDim)} />
            <path
              d={rails.out}
              className={cn(
                styles.railFlow,
                isTls ? styles.railTls : styles.railMediated,
                upperDim && styles.railDim,
              )}
            />

            {/* Lower unmediated bypass lane */}
            <path d={rails.bypassIn} className={cn(styles.railBase, !lowerActive && styles.railDim)} />
            <path
              d={rails.bypassIn}
              className={cn(styles.railFlow, styles.railBypass, !lowerActive && styles.railDim)}
            />

            <path d={rails.bypassOut} className={cn(styles.railBase, !lowerActive && styles.railDim)} />
            <path
              d={rails.bypassOut}
              className={cn(styles.railFlow, styles.railBypass, !lowerActive && styles.railDim)}
            />

            {/* Traveling optical packet beads */}
            {!prefersReduced && !upperDim && (
              <>
                <circle r="3.2" className={isTls ? styles.beadTls : styles.beadMediated}>
                  <animateMotion dur="2.6s" repeatCount="indefinite" path={rails.entry} />
                </circle>
                <circle r="3.2" className={isTls ? styles.beadTls : styles.beadMediated}>
                  <animateMotion dur="1.8s" begin="0.6s" repeatCount="indefinite" path={rails.mid} />
                </circle>
                <circle r="3.2" className={isTls ? styles.beadTls : styles.beadMediated}>
                  <animateMotion dur="2.1s" begin="1.1s" repeatCount="indefinite" path={rails.out} />
                </circle>
              </>
            )}
            {!prefersReduced && lowerActive && (
              <>
                <circle r="3.2" className={styles.beadBypass}>
                  <animateMotion dur="2.2s" repeatCount="indefinite" path={rails.bypassIn} />
                </circle>
                <circle r="3.2" className={styles.beadBypass}>
                  <animateMotion dur="2.0s" begin="0.9s" repeatCount="indefinite" path={rails.bypassOut} />
                </circle>
              </>
            )}
          </svg>
        )}

        {/* Crisp glass HTML node topology */}
        <div className={styles.topologyGrid} aria-label="Interactive network mediation topology">
          {/* Column 1: Agent / child process */}
          <button
            ref={agentRef}
            type="button"
            className={cn(
              styles.nodeCard,
              styles.nodeAgent,
              activeNodeId === 'agent' && styles.nodeSelected,
            )}
            aria-pressed={activeNodeId === 'agent'}
            onClick={() => setSelectedNode('agent')}
          >
            <div className={styles.nodeHead}>
              <span className={styles.nodeIconWrap}>
                <Cpu size={14} strokeWidth={1.75} aria-hidden="true" />
              </span>
              <span className={styles.nodeKind}>Source</span>
            </div>
            <h3 className={styles.nodeTitle}>Agent / child</h3>
            <p className={styles.nodeMeta}>HTTP · WS · MCP · raw socket</p>
            <span className={styles.nodeFooter}>
              {isBypass ? 'inherit (default)' : 'Client process'}
            </span>
          </button>

          {/* Column 2: Dual lanes — Mediated upper, Unmediated lower */}
          <div className={styles.centerLanes}>
            <div className={styles.upperLane}>
              <button
                ref={proxyRef}
                type="button"
                className={cn(
                  styles.nodeCard,
                  styles.nodeMediated,
                  isMediated && styles.nodeActiveMediated,
                  activeNodeId === 'proxy' && styles.nodeSelected,
                  upperDim && styles.nodeDimmed,
                )}
                aria-pressed={activeNodeId === 'proxy'}
                onClick={() => setSelectedNode('proxy')}
              >
                <div className={styles.nodeHead}>
                  <span className={cn(styles.nodeIconWrap, isMediated && styles.iconMediated)}>
                    <ShieldCheck size={14} strokeWidth={1.75} aria-hidden="true" />
                  </span>
                  <span className={styles.nodeBadge}>
                    {isTls ? 'Optional MITM' : isBypass ? 'Skipped' : 'Enforced'}
                  </span>
                </div>
                <h3 className={styles.nodeTitle}>Watchman proxy</h3>
                <p className={styles.nodeMeta}>URL · SSRF · DLP · Receipt v2</p>
                <span className={styles.nodeFooter}>
                  {isTls ? 'Local CA required' : 'Policy & evidence'}
                </span>
              </button>

              <button
                ref={gateRef}
                type="button"
                className={cn(
                  styles.nodeCard,
                  styles.nodeMediated,
                  isTls && styles.nodeActiveTls,
                  activeNodeId === 'gate' && styles.nodeSelected,
                  upperDim && styles.nodeDimmed,
                )}
                aria-pressed={activeNodeId === 'gate'}
                onClick={() => setSelectedNode('gate')}
              >
                <div className={styles.nodeHead}>
                  <span className={cn(styles.nodeIconWrap, isTls && styles.iconTls)}>
                    {isTls ? (
                      <Lock size={14} strokeWidth={1.75} aria-hidden="true" />
                    ) : (
                      <Network size={14} strokeWidth={1.75} aria-hidden="true" />
                    )}
                  </span>
                  <span className={styles.nodeBadge}>
                    {isTls ? 'Opaque' : isBypass ? 'Bypassed' : 'IP-pinned'}
                  </span>
                </div>
                <h3 className={styles.nodeTitle}>
                  {isTls ? 'CONNECT check' : 'Destination gate'}
                </h3>
                <p className={styles.nodeMeta}>
                  {isTls ? 'SNI · host · port' : 'ValidateDialTarget · 3xx'}
                </p>
                <span className={styles.nodeFooter}>
                  {isTls ? 'Inner bytes unread' : 'No env proxy chain'}
                </span>
              </button>
            </div>

            <div className={styles.boundarySeam}>
              <span className={styles.seamLabel}>Boundary ends · OS egress control required below</span>
            </div>

            <button
              ref={bypassRef}
              type="button"
              className={cn(
                styles.nodeCard,
                styles.nodeBypass,
                lowerActive && styles.nodeActiveBypass,
                activeNodeId === 'bypass' && styles.nodeSelectedBypass,
                !lowerActive && styles.nodeDimmedSoft,
              )}
              aria-pressed={activeNodeId === 'bypass'}
              onClick={() => setSelectedNode('bypass')}
            >
              <div className={styles.nodeHead}>
                <span className={cn(styles.nodeIconWrap, lowerActive && styles.iconBypass)}>
                  <ShieldOff size={14} strokeWidth={1.75} aria-hidden="true" />
                </span>
                <span className={cn(styles.nodeBadge, lowerActive && styles.badgeBypass)}>
                  {lowerActive ? 'Unobserved · R-01' : 'Outside proxy'}
                </span>
              </div>
              <div className={styles.bypassBody}>
                <h3 className={styles.nodeTitle}>Direct sockets &amp; unsupported transports</h3>
                <ul className={styles.chipRow} aria-label="Unobserved transports">
                  {BYPASS_CHIPS.map((chip) => (
                    <li key={chip} className={styles.transportChip}>
                      {chip}
                    </li>
                  ))}
                </ul>
              </div>
            </button>
          </div>

          {/* Column 3: External destinations */}
          <div className={styles.rightColumn}>
            <button
              ref={externalRef}
              type="button"
              className={cn(
                styles.nodeCard,
                styles.nodeDest,
                activeNodeId === 'external' && styles.nodeSelected,
                upperDim && styles.nodeDimmed,
              )}
              aria-pressed={activeNodeId === 'external'}
              onClick={() => setSelectedNode('external')}
            >
              <div className={styles.nodeHead}>
                <span className={styles.nodeIconWrap}>
                  <Globe size={14} strokeWidth={1.75} aria-hidden="true" />
                </span>
                <span className={styles.nodeKind}>Upstream</span>
              </div>
              <h3 className={styles.nodeTitle}>External APIs</h3>
              <p className={styles.nodeMeta}>Public HTTPS · WSS · MCP</p>
              <span className={styles.nodeFooter}>Metadata IPs blocked</span>
            </button>

            <button
              ref={unmediatedRef}
              type="button"
              className={cn(
                styles.nodeCard,
                styles.nodeDest,
                lowerActive && styles.nodeActiveBypass,
                activeNodeId === 'unmediated' && styles.nodeSelectedBypass,
                !lowerActive && styles.nodeDimmedSoft,
              )}
              aria-pressed={activeNodeId === 'unmediated'}
              onClick={() => setSelectedNode('unmediated')}
            >
              <div className={styles.nodeHead}>
                <span className={cn(styles.nodeIconWrap, lowerActive && styles.iconBypass)}>
                  <ServerOff size={14} strokeWidth={1.75} aria-hidden="true" />
                </span>
                <span className={styles.nodeKind}>Unmediated</span>
              </div>
              <h3 className={styles.nodeTitle}>Direct host</h3>
              <p className={styles.nodeMeta}>Skips Watchman</p>
              <span className={cn(styles.nodeFooter, lowerActive && styles.footerBypass)}>
                Needs OS egress rule
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* Interactive docked node inspector strip */}
      <div className={styles.inspectorBar} aria-live="polite">
        <AnimatePresence mode="wait" initial={false}>
          <m.div
            key={`${mode}-${activeNodeId}`}
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -3 }}
            transition={{ duration: prefersReduced ? 0 : DURATION.micro, ease: EASE_OUT }}
            className={styles.inspectorContent}
          >
            <div className={styles.inspectorMeta}>
              <span className={styles.inspectorLabel}>{nodeInfo.label}</span>
              <code className={styles.inspectorPkg}>{nodeInfo.pkg}</code>
              <span
                className={cn(
                  styles.inspectorStatus,
                  isBypass &&
                    (activeNodeId === 'bypass' || activeNodeId === 'unmediated') &&
                    styles.statusBypass,
                )}
              >
                {nodeInfo.status}
              </span>
            </div>
            <p className={styles.inspectorNote}>{nodeInfo.note}</p>
          </m.div>
        </AnimatePresence>
      </div>
    </div>
  );
}
