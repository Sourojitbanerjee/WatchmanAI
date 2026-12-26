export type NetworkModeId = 'mediated' | 'tls' | 'bypass';

export type PathClassification =
  | 'FULLY_ENFORCED'
  | 'PARTIALLY_ENFORCED'
  | 'UNPROTECTED'
  | 'UNSUPPORTED';

export interface NetworkModeSpec {
  readonly id: NetworkModeId;
  readonly label: string;
  readonly headline: string;
  readonly scopeHeader: string;
  readonly summary: string;
  readonly activeChecks: readonly string[];
  readonly boundaryNote: string;
}

export interface NetworkInventoryStat {
  readonly classification: PathClassification;
  readonly count: number;
  readonly label: string;
  readonly detail: string;
  readonly tone: 'allow' | 'warn' | 'block' | 'neutral';
}

export interface RegisteredEgressPath {
  readonly id: string;
  readonly name: string;
  readonly transport: string;
  readonly classification: PathClassification;
  readonly note: string;
}

export const NETWORK_MODES: readonly NetworkModeSpec[] = [
  {
    id: 'mediated',
    label: 'Routed traffic',
    headline: 'Checked destination, pinned IP, full policy path',
    scopeHeader: 'X-Watchman-Inspection-Scope: mediated',
    summary:
      'Requests sent through /fetch, the forward HTTP proxy, the WebSocket proxy, or MCP bridges go through URL cleanup, SSRF checks, DNS validation, and IP-pinned dialing before connecting.',
    activeChecks: [
      'DialScanSnapshot locks onto the validated IP and double-checks it inside net.Dialer.Control.',
      'Outbound Watchman transports ignore ambient proxy environment variables (Proxy: nil).',
      'Redirect hops on /fetch and 3xx Location headers on forward and TLS-intercepted calls are checked first.',
    ],
    boundaryNote:
      'Because standard OS sockets cannot connect by hostname while guaranteeing an IP at the same instant, Watchman dials the verified IP directly to narrow DNS-rebinding windows.',
  },
  {
    id: 'tls',
    label: 'Encrypted HTTPS',
    headline: 'Explicit inspection scope headers on every CONNECT tunnel',
    scopeHeader: 'X-Watchman-Inspection-Scope: opaque_connect | opaque_passthrough | tls_intercept',
    summary:
      'With default tls_interception.enabled: false, CONNECT tunnels check destination, port, the SSRF safety floor, and SNI only—explicitly marking payload_inspection=unavailable. Missing CA cache or handshake failures fail closed.',
    activeChecks: [
      'Default opaque CONNECT emits X-Watchman-Inspection-Scope: opaque_connect and never claims payload inspection.',
      'With TLS interception and a locally trusted CA: decrypted HTTP, SSE, and WebSocket content goes through full scanning.',
      'Client handshake errors emit tls_handshake_failed; untrusted upstream certs return HTTP 502 with tls_validation_failed.',
    ],
    boundaryNote:
      'Hot reload rejects changes to TLS CA/cache settings. Risk R-02 remains open whenever TLS interception or an external TLS gateway is off.',
  },
  {
    id: 'bypass',
    label: 'Outside the boundary',
    headline: 'Direct sockets and unsupported protocols skip Watchman',
    scopeHeader: 'sandbox.network_mode: inherit (default) vs deny (opt-in)',
    summary:
      'Any app skipping the proxy, or any child process under default network_mode: inherit, can open raw TCP, UDP, or Unix sockets directly. Opt-in network_mode: deny enforces macOS Seatbelt or Linux CLONE_NEWNET.',
    activeChecks: [
      'Default inherit preserves backward compatibility and keeps R-01 direct-socket risk open.',
      'Opt-in sandbox.network_mode: deny blocks all child network access (including loopback/proxy) and fails closed where unsupported.',
      'Pair Watchman with OS firewall rules, container egress policy, or Kubernetes NetworkPolicy for unproxied hosts.',
    ],
    boundaryNote:
      'Risk R-01: Watchman has no kernel driver or eBPF hook. Running the proxy alone never intercepts arbitrary host traffic.',
  },
];

export const NETWORK_INVENTORY_STATS: readonly NetworkInventoryStat[] = [
  {
    classification: 'FULLY_ENFORCED',
    count: 18,
    label: 'Fully enforced',
    detail: 'All required controls wired in internal/egress',
    tone: 'allow',
  },
  {
    classification: 'PARTIALLY_ENFORCED',
    count: 3,
    label: 'Partially enforced',
    detail: 'Tracked paths with explicit unlogged or opaque gaps',
    tone: 'warn',
  },
  {
    classification: 'UNPROTECTED',
    count: 3,
    label: 'Unprotected',
    detail: 'Direct process sockets outside Watchman',
    tone: 'block',
  },
  {
    classification: 'UNSUPPORTED',
    count: 3,
    label: 'Unsupported',
    detail: 'Protocols Watchman does not implement or relay',
    tone: 'neutral',
  },
];

/**
 * Exact 27-path egress inventory matching `internal/egress/registry.go`.
 */
export const ALL_REGISTERED_PATHS: readonly RegisteredEgressPath[] = [
  // Fully enforced (18)
  { id: 'proxy.fetch.http', name: 'Fetch proxy HTTP/HTTPS GET/POST', transport: 'http', classification: 'FULLY_ENFORCED', note: 'URL scan, SSRF, DLP, pinned dial, per-hop redirect check.' },
  { id: 'proxy.forward.http', name: 'Forward HTTP proxy egress', transport: 'http', classification: 'FULLY_ENFORCED', note: 'Destination, DLP, 3xx Location pre-check, signed receipt.' },
  { id: 'proxy.connect.mitm', name: 'CONNECT with TLS interception', transport: 'https', classification: 'FULLY_ENFORCED', note: 'Local CA required; fails closed if CA cache absent or cert invalid.' },
  { id: 'proxy.sse.stream', name: 'HTTP SSE streaming response', transport: 'sse', classification: 'FULLY_ENFORCED', note: 'Rolling overlap window scan; tracked in ConnRegistry.' },
  { id: 'proxy.websocket', name: 'WebSocket proxy frames', transport: 'websocket', classification: 'FULLY_ENFORCED', note: 'Bidirectional text-frame scan; compression stripped.' },
  { id: 'proxy.http2.https_upstream', name: 'HTTP/2 over TLS upstream', transport: 'https', classification: 'FULLY_ENFORCED', note: 'Validated TLS 1.2+ with pinned destination dialer.' },
  { id: 'mcp.http.listener.json', name: 'MCP Streamable HTTP JSON', transport: 'http', classification: 'FULLY_ENFORCED', note: 'Input scan, tool policy, response scan, receipt v2.' },
  { id: 'mcp.http.listener.sse', name: 'MCP Streamable HTTP SSE', transport: 'sse', classification: 'FULLY_ENFORCED', note: 'Cross-event rolling inspection; kill-switch teardown.' },
  { id: 'mcp.http.bridge.json', name: 'MCP stdio-to-HTTP JSON bridge', transport: 'http', classification: 'FULLY_ENFORCED', note: 'Both request and upstream response inspected.' },
  { id: 'mcp.http.bridge.sse', name: 'MCP stdio-to-HTTP SSE bridge', transport: 'sse', classification: 'FULLY_ENFORCED', note: 'Stream scanning and ConnRegistry cancellation.' },
  { id: 'mcp.ws.bridge', name: 'MCP stdio-to-WebSocket bridge', transport: 'websocket', classification: 'FULLY_ENFORCED', note: 'Bidirectional frame checks over ws/wss.' },
  { id: 'mcp.stdio.pipe', name: 'MCP stdio pipe mediation', transport: 'stdio', classification: 'FULLY_ENFORCED', note: 'Local IPC JSON-RPC framing, DLP, and policy checks.' },
  { id: 'evidence.remote.delivery.https', name: 'Remote evidence delivery', transport: 'https', classification: 'FULLY_ENFORCED', note: 'Pinned HTTPS delivery with fail-closed correction receipt.' },
  { id: 'evidence.remote.fetch.https', name: 'Remote evidence verify fetch', transport: 'https', classification: 'FULLY_ENFORCED', note: 'TLS-verified fetch with offline signature verification.' },
  { id: 'telemetry.http.export', name: 'Telemetry HTTP export', transport: 'https', classification: 'FULLY_ENFORCED', note: 'Webhook/Splunk/Elastic with verified TLS and no redirects.' },
  { id: 'telemetry.syslog.udp', name: 'Syslog UDP export', transport: 'udp', classification: 'FULLY_ENFORCED', note: 'RFC 5424 sanitized JSON MSG payload.' },
  { id: 'telemetry.syslog.tcp', name: 'Syslog TCP export', transport: 'tcp', classification: 'FULLY_ENFORCED', note: 'RFC 5424 framed TCP transport with destination checks.' },
  { id: 'telemetry.syslog.tls', name: 'Syslog TLS export', transport: 'tls', classification: 'FULLY_ENFORCED', note: 'Verified TLS RFC 5424 syslog export.' },
  // Partially enforced (3)
  { id: 'proxy.connect.opaque', name: 'CONNECT opaque TCP/TLS tunnel', transport: 'tcp', classification: 'PARTIALLY_ENFORCED', note: 'Host, port, SNI, and pinning enforced; inner encrypted bytes unread.' },
  { id: 'dns.resolution', name: 'Mediated DNS lookup & pinning', transport: 'dns', classification: 'PARTIALLY_ENFORCED', note: 'Resolved A/AAAA checked for SSRF; OS resolver unencrypted, no per-lookup receipt.' },
  { id: 'cli.admin_client.http', name: 'CLI admin API client egress', transport: 'http', classification: 'PARTIALLY_ENFORCED', note: 'Pinned dialer, TLS 1.2+, redirect reject; CLI calls omit flight-recorder receipt.' },
  // Unprotected (3)
  { id: 'process.raw_tcp.direct', name: 'Direct subprocess TCP socket', transport: 'tcp', classification: 'UNPROTECTED', note: 'Bypasses Watchman under default inherit; block with network_mode: deny or firewall.' },
  { id: 'process.raw_udp.direct', name: 'Direct subprocess UDP/QUIC', transport: 'udp', classification: 'UNPROTECTED', note: 'Direct UDP including QUIC and DNS skips proxy mediation.' },
  { id: 'process.unix_socket.direct', name: 'Direct Unix domain socket', transport: 'unix', classification: 'UNPROTECTED', note: 'No Unix domain socket mediation is implemented.' },
  // Unsupported (3)
  { id: 'dns.encrypted_transport', name: 'Encrypted DNS (DoH / DoT)', transport: 'dns', classification: 'UNSUPPORTED', note: 'No built-in DoH/DoT client; delegates to OS resolver.' },
  { id: 'http2.cleartext', name: 'Cleartext HTTP/2 (h2c)', transport: 'http', classification: 'UNSUPPORTED', note: 'No h2c listener or upstream; plaintext uses HTTP/1.1 only.' },
  { id: 'http3.quic', name: 'HTTP/3 / QUIC transport', transport: 'quic', classification: 'UNSUPPORTED', note: 'No HTTP/3 or QUIC listener, relay, or upstream transport.' },
];
