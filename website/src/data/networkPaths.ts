export type NetworkModeId = 'mediated' | 'tls' | 'bypass';

export interface NetworkModeSpec {
  readonly id: NetworkModeId;
  readonly label: string;
  readonly headline: string;
  readonly summary: string;
  readonly activeChecks: readonly string[];
  readonly boundaryNote: string;
}

export interface NetworkInventoryStat {
  readonly count: number;
  readonly label: string;
  readonly detail: string;
  readonly tone: 'allow' | 'warn' | 'block' | 'neutral';
}

export interface NetworkPathItem {
  readonly id: string;
  readonly classification: 'PARTIALLY_ENFORCED' | 'UNPROTECTED' | 'UNSUPPORTED';
  readonly reason: string;
}

export const NETWORK_MODES: readonly NetworkModeSpec[] = [
  {
    id: 'mediated',
    label: 'Routed traffic',
    headline: 'Checked destination, pinned IP, full policy path',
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
    headline: 'Inspecting encrypted bodies requires local TLS interception',
    summary:
      'With default tls_interception.enabled: false, HTTPS CONNECT tunnels check destination, port, the SSRF safety floor, and optional SNI metadata only. Encrypted payloads are not decrypted or scanned.',
    activeChecks: [
      'Default opaque CONNECT: host, port, SNI, IP pinning, and tunnel limits stay enforced.',
      'With TLS interception and a locally trusted CA: decrypted HTTP, SSE, and WebSocket content goes through full scanning.',
      'Upstream certificate verification is never turned off or downgraded.',
    ],
    boundaryNote:
      'Risk R-02 remains an open architectural boundary whenever TLS interception or an external TLS gateway is off.',
  },
  {
    id: 'bypass',
    label: 'Outside the boundary',
    headline: 'Direct sockets and unsupported protocols skip Watchman',
    summary:
      'Any app that skips the proxy, or any child process started under watchman exec or MCP stdio, can open raw TCP, UDP, or Unix domain sockets directly without Watchman seeing the traffic.',
    activeChecks: [
      'Tracked child processes still get lifecycle supervision, kill-switch teardown, and containment where supported.',
      'SSRF, DNS pinning, secret scanning, prompt-injection, policy, and approval rules do not see direct child sockets.',
      'For untrusted agents, add OS firewall rules, container egress policy, or Kubernetes NetworkPolicy allowing outbound traffic only via Watchman.',
    ],
    boundaryNote:
      'Risk R-01: Watchman has no kernel driver, eBPF hook, or network-namespace isolation. Running the proxy alone never intercepts arbitrary host traffic.',
  },
];

export const NETWORK_INVENTORY_STATS: readonly NetworkInventoryStat[] = [
  {
    count: 18,
    label: 'Fully enforced',
    detail: 'All required controls applied in internal/egress',
    tone: 'allow',
  },
  {
    count: 3,
    label: 'Partially enforced',
    detail: 'Tracked paths with explicit unlogged or opaque gaps',
    tone: 'warn',
  },
  {
    count: 3,
    label: 'Unprotected',
    detail: 'Direct process sockets outside Watchman',
    tone: 'block',
  },
  {
    count: 3,
    label: 'Unsupported',
    detail: 'Protocols Watchman does not implement or relay',
    tone: 'neutral',
  },
];

export const PARTIAL_PATHS: readonly NetworkPathItem[] = [
  {
    id: 'cli.admin_client.http',
    classification: 'PARTIALLY_ENFORCED',
    reason: 'Pinned dialer, TLS 1.2+, and redirect rejection applied; CLI calls do not emit runtime flight-recorder evidence.',
  },
  {
    id: 'dns.resolution',
    classification: 'PARTIALLY_ENFORCED',
    reason: 'Resolved A/AAAA answers checked against SSRF ranges; OS resolver transport is unencrypted and per-lookup evidence is not recorded.',
  },
  {
    id: 'proxy.connect.opaque',
    classification: 'PARTIALLY_ENFORCED',
    reason: 'Destination, port, SNI, and pinning enforced; encrypted payload is not inspected unless TLS interception is enabled.',
  },
];

export const UNPROTECTED_AND_UNSUPPORTED_PATHS: readonly NetworkPathItem[] = [
  {
    id: 'process.raw_tcp.direct',
    classification: 'UNPROTECTED',
    reason: 'Direct TCP/TLS sockets opened by subprocesses or unproxied hosts bypass Watchman.',
  },
  {
    id: 'process.raw_udp.direct',
    classification: 'UNPROTECTED',
    reason: 'Direct UDP including QUIC and DNS bypasses Watchman mediation.',
  },
  {
    id: 'process.unix_socket.direct',
    classification: 'UNPROTECTED',
    reason: 'No Unix domain socket mediation is implemented.',
  },
  {
    id: 'dns.encrypted_transport',
    classification: 'UNSUPPORTED',
    reason: 'No built-in DoH or DoT client; resolution delegates to the system resolver.',
  },
  {
    id: 'http2.cleartext',
    classification: 'UNSUPPORTED',
    reason: 'No h2c listener or upstream transport; plaintext forward traffic uses HTTP/1.1 only.',
  },
  {
    id: 'http3.quic',
    classification: 'UNSUPPORTED',
    reason: 'No HTTP/3 or QUIC listener, proxy relay, or upstream transport.',
  },
];
