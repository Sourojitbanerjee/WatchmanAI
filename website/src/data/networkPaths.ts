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
    label: 'Mediated egress',
    headline: 'Validated destination, pinned dial, full policy path',
    summary:
      'Requests entering /fetch, the forward HTTP proxy, WebSocket proxy, or MCP HTTP/SSE/WS bridges pass URL normalization, SSRF checks, DNS resolution validation, and IP-pinned outbound dialing before connect(2).',
    activeChecks: [
      'DialScanSnapshot pins concrete resolved IPs and re-validates inside net.Dialer.Control.',
      'Environment proxy chaining is disabled (Proxy: nil) on Watchman outbound transports.',
      'Redirect hops on /fetch and 3xx Location headers on forward/MITM paths are pre-validated.',
    ],
    boundaryNote:
      'POSIX sockets lack an atomic connect-by-hostname-with-expected-IP syscall, so dialing the validated IP literal directly is Watchman’s TOCTOU mitigation.',
  },
  {
    id: 'tls',
    label: 'TLS opaque vs. MITM',
    headline: 'Encrypted payload inspection depends on TLS interception',
    summary:
      'With default tls_interception.enabled: false, CONNECT tunnels verify destination, port, SSRF floor, and optional SNI metadata only. Encrypted inner bytes are not decrypted or scanned for DLP or prompt injection.',
    activeChecks: [
      'Default opaque CONNECT: destination, port, SNI, pinning, and tunnel limits remain enforced.',
      'With TLS interception and a locally trusted CA: decrypted inner HTTP, SSE, and WebSocket traffic runs the full inspection pipeline.',
      'Upstream TLS verification is never skipped or downgraded.',
    ],
    boundaryNote:
      'Risk R-02 remains documented as an architectural boundary when TLS interception or an external terminating gateway is not configured.',
  },
  {
    id: 'bypass',
    label: 'Outside the boundary',
    headline: 'Direct sockets and unsupported transports fall outside mediation',
    summary:
      'Any process that skips the proxy, or any child spawned by watchman exec or MCP stdio, can open raw TCP, UDP, or Unix domain sockets directly without Watchman observing the traffic.',
    activeChecks: [
      'Tracked children still receive process supervision, kill-switch teardown, and containment where supported.',
      'SSRF, DNS pinning, DLP, prompt-injection, policy, and approval controls do not inspect direct child sockets.',
      'Pair untrusted agents with OS firewall rules, container egress policy, or Kubernetes NetworkPolicy allowing egress only through Watchman.',
    ],
    boundaryNote:
      'Risk R-01: Watchman has no kernel driver, eBPF hook, or network-namespace isolation. Starting the proxy alone never intercepts arbitrary host traffic.',
  },
];

export const NETWORK_INVENTORY_STATS: readonly NetworkInventoryStat[] = [
  {
    count: 18,
    label: 'Fully enforced',
    detail: 'All required controls declared applied in internal/egress',
    tone: 'allow',
  },
  {
    count: 3,
    label: 'Partially enforced',
    detail: 'Tracked paths with explicit missing control metadata',
    tone: 'warn',
  },
  {
    count: 3,
    label: 'Unprotected',
    detail: 'Direct process sockets outside Watchman mediation',
    tone: 'block',
  },
  {
    count: 3,
    label: 'Unsupported',
    detail: 'Transports Watchman does not implement or relay',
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
