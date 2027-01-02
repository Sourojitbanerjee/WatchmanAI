export type CapabilityStatus = 'implemented' | 'opt-in' | 'partial' | 'conditional';

export interface CapabilityItem {
  readonly id: string;
  readonly domain: string;
  readonly summary: string;
  readonly status: CapabilityStatus;
  readonly statusLabel: string;
  readonly controls: readonly string[];
  readonly packages: readonly string[];
  readonly limitation: string;
  readonly sourceLabel: string;
  readonly sourceUrl: string;
}

export const CAPABILITY_FILTERS: readonly { id: 'all' | CapabilityStatus; label: string }[] = [
  { id: 'all', label: 'All areas' },
  { id: 'implemented', label: 'On by default' },
  { id: 'opt-in', label: 'Optional' },
  { id: 'partial', label: 'Pattern-based' },
  { id: 'conditional', label: 'Depends on OS' },
];

export const CAPABILITY_ITEMS: readonly CapabilityItem[] = [
  {
    id: 'prompt-injection',
    domain: 'Prompt-injection checks',
    summary: 'Spots known attempts to override agent instructions across inputs, tool replies, and streams.',
    status: 'partial',
    statusLabel: 'Pattern-based',
    controls: [
      'Checks agent inputs, web responses, MCP tool arguments and results, and live SSE or WebSocket text.',
      'Core prompt-injection checks stay active even when response_scanning.exempt_domains skips optional rules.',
      'Uses a rolling overlap window across streamed chunks (512 bytes by default via streaming_inspection.window_bytes).',
    ],
    packages: ['internal/scanner', 'internal/httpstream', 'internal/mcp'],
    limitation:
      'Relies on known patterns and heuristics. It cannot promise to catch brand-new phrasing or attacks split past the overlap window.',
    sourceLabel: 'docs/security-model.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security-model.md',
  },
  {
    id: 'dlp-redaction',
    domain: 'Secret detection and redaction',
    summary: 'Flags API keys, canary tokens, high-entropy strings, and wallet addresses, then strips them from logs.',
    status: 'partial',
    statusLabel: 'Pattern-based',
    controls: [
      'Looks for common credential formats, environment values, canary tokens, and unusual entropy after bounded decoding.',
      'Validates BTC Bech32/Base58Check, mixed-case ETH EIP-55 checksums, and keyword-scoped Solana addresses.',
      'Redacts matched secret text before writing audit logs, findings, or signed receipts.',
    ],
    packages: ['internal/scanner', 'internal/redact', 'internal/seedprotect', 'internal/finding'],
    limitation:
      'Custom, newly invented, or heavily disguised secrets can slip through. Entropy checks can also flag harmless random strings.',
    sourceLabel: 'docs/known-limitations.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/known-limitations.md',
  },
  {
    id: 'mcp-security',
    domain: 'MCP and agent-to-agent checks',
    summary: 'Inspects tool calls and replies in both directions, watching for poisoned or changed tool definitions.',
    status: 'implemented',
    statusLabel: 'On by default',
    controls: [
      'mcp_input_scanning and mcp_tool_scanning default to on; setting false in YAML turns them off explicitly.',
      'Checks JSON-RPC framing, tool schemas, secrets inside definitions, and supported A2A messages.',
      'Supports optional mcp_tool_policy, session binding, tool-chain rules, and saved hash baselines via watchman mcp baseline.',
    ],
    packages: ['internal/mcp', 'internal/mcp/policy', 'internal/mcp/tools', 'internal/mcp/chains'],
    limitation:
      'Saved baselines compare target strings and canonical SHA-256 hashes, not server certificates. Turning off optional checks prints a startup warning.',
    sourceLabel: 'docs/mcp-integration.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/mcp-integration.md',
  },
  {
    id: 'network-ssrf',
    domain: 'Safe outbound connections',
    summary: 'Blocks cloud metadata addresses, checks DNS answers, pins resolved IPs before dialing, and checks redirects.',
    status: 'implemented',
    statusLabel: 'On by default',
    controls: [
      'Blocks cloud metadata IPs, disguised IP formats, private and link-local ranges, CRLF tricks, and disallowed schemes.',
      'DialScanSnapshot and PinnedDialer connect straight to the validated IP to cut down DNS-rebinding windows.',
      'Checks redirect targets on /fetch and pre-checks 3xx Location headers on forward HTTP and TLS-intercepted traffic.',
    ],
    packages: ['internal/network', 'internal/destination', 'internal/proxy', 'internal/egress'],
    limitation:
      'Applies only to traffic routed through Watchman. Encrypted HTTPS CONNECT tunnels stay unread unless TLS interception is turned on.',
    sourceLabel: 'docs/security/phase-8.3-completion-report.md',
    sourceUrl:
      'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security/phase-8.3-completion-report.md',
  },
  {
    id: 'policy-enforcement',
    domain: 'Rules and core safety floor',
    summary: 'Validates YAML policy strictly, applies the strictest verdict first, and keeps critical blocks locked on.',
    status: 'implemented',
    statusLabel: 'On by default',
    controls: [
      'Single-document YAML loader rejects unknown fields, wrong types, duplicate documents, and non-finite numbers.',
      'Applies one consistent order: KILL_SWITCH > CONTAIN > BLOCK > REQUIRE_APPROVAL > WARN > ALLOW.',
      'Setting enforce: false turns flexible BLOCK rules into warnings while keeping core safety denials active.',
    ],
    packages: ['internal/config', 'internal/enforce', 'internal/decision', 'internal/rules'],
    limitation:
      'Listening on a non-loopback address prints a warning instead of failing startup; restrict access with network rules or a firewall.',
    sourceLabel: 'docs/configuration.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/configuration.md',
  },
  {
    id: 'approvals',
    domain: 'Human approvals',
    summary: 'Pauses sensitive actions until an authorized operator grants a one-time approval tied to that exact request.',
    status: 'opt-in',
    statusLabel: 'Optional',
    controls: [
      'Ties each approval ID via SHA-256 to the session, agent, transport, action, target, arguments digest, and policy hash.',
      'Rejects missing, expired, denied, altered, or reused approval IDs (approval_replay).',
      'Managed through the bearer-authenticated Admin API (/api/v1/approvals) and the watchman approve CLI.',
    ],
    packages: ['internal/approval', 'internal/enforce/admin_api.go'],
    limitation:
      'Off by default and requires an Admin API bearer token (returns 503 without one). Confirmation codes never reach the caller.',
    sourceLabel: 'docs/integration-examples.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/integration-examples.md',
  },
  {
    id: 'killswitch-containment',
    domain: 'Kill switch and isolation',
    summary: 'Stops one session, one agent, or the entire runtime immediately and closes tracked connections.',
    status: 'opt-in',
    statusLabel: 'Optional',
    controls: [
      'Global kill switch can be triggered from config, the Admin API, SIGUSR1, or a sentinel file.',
      'Bounded containment caps duration at max_duration_seconds and blocks tracked sessions from hopping transports.',
      'Shared ConnRegistry closes active WebSocket relays, CONNECT tunnels, SSE streams, and tracked child processes.',
    ],
    packages: ['internal/killswitch', 'internal/containment', 'internal/enforce'],
    limitation:
      'Emergency stops override fail_closed evidence rules so an unreachable log server can never hold back a kill switch.',
    sourceLabel: 'docs/security-model.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security-model.md',
  },
  {
    id: 'subprocess-supervision',
    domain: 'Child process controls',
    summary: 'Checks working directories, scrubs environment variables, and applies process limits supported by your OS.',
    status: 'conditional',
    statusLabel: 'Depends on OS',
    controls: [
      'Linux: process groups (Setpgid), parent-death signal, pre-exec setrlimit helper, and opt-in CLONE_NEWNET network_mode: deny.',
      'macOS: process-group cleanup and optional Seatbelt profiles including (deny network*) under network_mode: deny.',
      'Windows: suspended CREATE_SUSPENDED launch, Job Object assignment, NtResumeProcess, and CTRL_BREAK graceful stop.',
    ],
    packages: ['internal/process'],
    limitation:
      'Default network_mode remains inherit. Watchman does not apply Landlock, seccomp, or user namespaces, and Windows/js-wasm fail closed for network_mode: deny.',
    sourceLabel: 'docs/platform-support.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/platform-support.md',
  },
  {
    id: 'evidence-audit',
    domain: 'Tamper-evident records',
    summary: 'Writes redacted receipts into a hash-chained log with optional signatures and an offline checker.',
    status: 'implemented',
    statusLabel: 'On by default',
    controls: [
      'Saves canonical JSON receipts (schema_version: 2; legacy v1 verifiable) with optional Ed25519 signing (purpose: receipt-signing).',
      'Holds a lifetime-exclusive OS file lock (flock / LockFileEx) with diagnostic recorder.lease so a second writer fails ErrWriterActive.',
      'Appends signed BLOCK correction receipts superseding allowed entries when fail_closed remote delivery fails.',
    ],
    packages: ['internal/receipt', 'internal/flightrecorder', 'internal/evidence', 'internal/signing'],
    limitation:
      'Anyone who steals the local signing key can rewrite the local log. POSIX locks require single-writer volumes; use NTFS ACLs on Windows.',
    sourceLabel: 'docs/evidence-architecture.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/evidence-architecture.md',
  },
];

export const NOT_IMPLEMENTED_NOTES: readonly string[] = [
  'External NIST ACVP KAT validation pending before claiming formal FIPS 205 certification for SLH-DSA-SHAKE-128f',
  'Host-wide kernel eBPF firewalling for unproxied apps (use network_mode: deny, Landlock/seccomp, or NetworkPolicy)',
  'Native Windows T-14 runner validation for Job Object / ACL / symlink runtime checks',
  'Independent third-party security audit (current reports are project-authored)',
];
