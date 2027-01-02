export interface IntegrationEntry {
  readonly name: string;
  readonly detail: string;
  readonly categoryNote?: string;
}

export interface IntegrationGroup {
  readonly id: string;
  readonly title: string;
  readonly caveat: string;
  readonly items: readonly IntegrationEntry[];
  readonly sourceLabel: string;
  readonly sourceUrl: string;
}

export const MEDIATION_PROTOCOLS: readonly IntegrationEntry[] = [
  { name: 'HTTP /fetch proxy', detail: 'Buffered GET/POST inspection with per-hop redirect validation.' },
  { name: 'Forward HTTP and CONNECT', detail: 'HTTP/1.1, HTTP/2 over TLS, optional local-CA TLS interception.' },
  { name: 'WebSocket proxy', detail: 'RFC 6455 bidirectional text-frame inspection and compression stripping.' },
  { name: 'MCP stdio proxy', detail: 'Subprocess JSON-RPC mediation on standard input and output.' },
  { name: 'MCP HTTP and SSE listener', detail: 'Reverse listener and upstream bridge with rolling cross-event checks.' },
  { name: 'MCP WebSocket bridge', detail: 'Bidirectional MCP inspection over ws/wss upstreams.' },
  { name: 'Offline MCP scanner', detail: 'watchman mcp scan evaluates newline-delimited JSON-RPC responses.' },
  { name: 'A2A message inspection', detail: 'Inspection of supported agent-to-agent protocol methods and Agent Cards.' },
  { name: 'Authenticated Admin API', detail: 'Kill switch, containment, and approval routes behind a bearer token.' },
  { name: 'Prometheus metrics', detail: 'GET /metrics with 512-series cap and fixed label vocabularies.' },
];

export const INTEGRATION_GROUPS: readonly IntegrationGroup[] = [
  {
    id: 'exporters',
    title: 'Telemetry exporters and remote sinks',
    caveat:
      'SIEM exporters are tested against local test servers, not live production Splunk, Elastic, or syslog relays.',
    items: [
      { name: 'Webhook (JSON POST)', detail: 'Bearer token file, verified TLS, same-origin redirects.' },
      { name: 'Syslog (RFC 5424)', detail: 'UDP, TCP, or verified TLS with sanitized JSON MSG.' },
      { name: 'Splunk HEC', detail: 'Standard event envelope with Authorization: Splunk token.' },
      { name: 'Elastic bulk API', detail: 'NDJSON create actions; bulk errors flagged as delivery failures.' },
      { name: 'HTTPS evidence sink', detail: 'Canonical envelope forwarding with optional require_ack echo check.' },
      { name: 'S3-compatible PUT store', detail: 'Authenticated PUT only; immutability is not configured or verified.' },
    ],
    sourceLabel: 'docs/siem-integrations.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/siem-integrations.md',
  },
  {
    id: 'presets',
    title: 'Starter policies (not plugins)',
    caveat:
      'Built-in YAML policy files with allowlist and action defaults. They are not native editor plugins or SDKs.',
    items: [
      { name: 'strict.yaml', detail: 'Allowlist-only, default block posture.' },
      { name: 'balanced.yaml', detail: 'Blocklist posture, default warn (safety controls enforced).' },
      { name: 'audit.yaml', detail: 'Observational warn defaults; set enforce: false for audit-only.' },
      { name: 'generic-agent.yaml', detail: 'General-purpose agent starting posture.' },
      { name: 'claude-code.yaml', detail: 'Coding-agent allowlist and blocking YAML preset.' },
      { name: 'cursor.yaml', detail: 'IDE coding-agent allowlist and blocking YAML preset.' },
      { name: 'hostile-model.yaml', detail: 'Restrictive allowlist-only hostile-input testing preset.' },
    ],
    sourceLabel: 'docs/configuration.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/configuration.md',
  },
  {
    id: 'examples-deploy',
    title: 'Repository examples and deployment assets',
    caveat:
      'Compose and Kubernetes manifests pass static validation; live Docker and cluster runtime were not executed in the documented audit environment.',
    items: [
      { name: 'examples/demo', detail: 'Five-case local MCP fixture with evidence verification and tamper check.' },
      { name: 'examples/local-mcp', detail: 'Dependency-free Python local MCP origin fixture.' },
      { name: 'examples/quickstart', detail: 'Minimal local loopback quick-start policy.' },
      { name: 'Dockerfile and compose.yaml', detail: 'Distroless non-root image template (tags, not digests).' },
      { name: 'deploy/kubernetes', detail: 'Single-replica Deployment, PVC, Service, and NetworkPolicy manifests.' },
    ],
    sourceLabel: 'docs/known-limitations.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/known-limitations.md',
  },
];

export const EXCLUDED_INTEGRATIONS: readonly { name: string; reason: string }[] = [
  {
    name: 'OpenTelemetry gRPC (OTLP/gRPC)',
    reason: 'Watchman ships native OTLP/HTTP JSON (/v1/logs) export; OTLP/gRPC protobuf transport is not bundled to keep dependencies minimal.',
  },
  {
    name: 'Browserless example',
    reason: 'Standalone Playwright CDP script in examples/browserless; Watchman does not depend on or integrate with it.',
  },
  {
    name: 'Native IDE plugins or language SDKs',
    reason: 'No editor extension ships; clients integrate via watchman wrap, HTTP/WS/MCP proxies, or watchman scan-api.',
  },
  {
    name: 'External FIPS 205 certification',
    reason: 'Pure-Go SLH-DSA-SHAKE-128f ships with automated round-trip/tamper tests; run external NIST ACVP KAT validation before claiming formal certification.',
  },
];
