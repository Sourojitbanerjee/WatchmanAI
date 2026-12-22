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
  { id: 'implemented', label: 'Default on' },
  { id: 'opt-in', label: 'Opt-in' },
  { id: 'partial', label: 'Heuristic or partial' },
  { id: 'conditional', label: 'Platform conditional' },
];

export const CAPABILITY_ITEMS: readonly CapabilityItem[] = [
  {
    id: 'prompt-injection',
    domain: 'Prompt-injection detection',
    summary: 'Pattern-based scanning across inspected inputs, tool responses, and rolling streams.',
    status: 'partial',
    statusLabel: 'Heuristic',
    controls: [
      'Scans agent inputs, HTTP responses, MCP tool arguments and results, and SSE/WebSocket text frames.',
      'Immutable core prompt-injection rules remain active even when response_scanning.exempt_domains skips non-core patterns.',
      'Rolling cross-event overlap window defaults to 512 bytes (streaming_inspection.window_bytes).',
    ],
    packages: ['internal/scanner', 'internal/httpstream', 'internal/mcp'],
    limitation:
      'Detection relies on patterns and heuristics and cannot guarantee detection of novel prompt-injection payloads or chunks split beyond the configured window.',
    sourceLabel: 'docs/security-model.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security-model.md',
  },
  {
    id: 'dlp-redaction',
    domain: 'Sensitive-data detection and redaction',
    summary: 'Credential, secret, canary, entropy, and crypto-address scanning with redacted findings.',
    status: 'partial',
    statusLabel: 'Heuristic',
    controls: [
      'Detects known secret formats, environment values, canary tokens, and high-entropy assignments with bounded multi-pass decoding.',
      'Validates BTC Bech32/Base58Check, mixed-case ETH EIP-55 checksums, and keyword-scoped 32-byte Base58 Solana formats.',
      'Redacts matched secret substrings before serialization into audit logs, findings, and receipts.',
    ],
    packages: ['internal/scanner', 'internal/redact', 'internal/seedprotect', 'internal/finding'],
    limitation:
      'New, re-encoded, or obfuscated secrets may evade detection. Entropy checks can produce false positives on benign high-entropy strings.',
    sourceLabel: 'docs/known-limitations.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/known-limitations.md',
  },
  {
    id: 'mcp-security',
    domain: 'MCP and A2A inspection',
    summary: 'Bidirectional JSON-RPC mediation, tool poisoning and drift checks, and opt-in policy rules.',
    status: 'implemented',
    statusLabel: 'Default on',
    controls: [
      'mcp_input_scanning and mcp_tool_scanning default to enabled; explicit false is respected in YAML.',
      'Strict JSON-RPC framing checks, schema inspection, secret-in-definition checks, and supported A2A message inspection.',
      'Optional mcp_tool_policy, mcp_session_binding, tool_chain_detection, and persistent canonical-hash baselines via watchman mcp baseline.',
    ],
    packages: ['internal/mcp', 'internal/mcp/policy', 'internal/mcp/tools', 'internal/mcp/chains'],
    limitation:
      'Persistent baselines track target strings and canonical SHA-256 hashes, not cryptographic server identity. Optional MCP controls print a startup warning when disabled.',
    sourceLabel: 'docs/mcp-integration.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/mcp-integration.md',
  },
  {
    id: 'network-ssrf',
    domain: 'Network and SSRF protection',
    summary: 'Immutable metadata floor, DNS validation, IP-pinned outbound dialing, and redirect checks.',
    status: 'implemented',
    statusLabel: 'Default on',
    controls: [
      'Blocks cloud metadata literals, alternate IP encodings, private/link-local/multicast ranges, and CRLF or disallowed schemes.',
      'DialScanSnapshot and PinnedDialer validate concrete resolved IPs at connect time to reduce DNS-rebinding races.',
      'Validates redirect hops on /fetch and pre-validates 3xx Location targets on forward HTTP and TLS-intercepted traffic.',
    ],
    packages: ['internal/network', 'internal/destination', 'internal/proxy', 'internal/egress'],
    limitation:
      'Covers only mediated paths. Opaque HTTPS CONNECT tunnels are not content-inspected unless TLS interception is enabled.',
    sourceLabel: 'docs/security/phase-8.3-completion-report.md',
    sourceUrl:
      'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security/phase-8.3-completion-report.md',
  },
  {
    id: 'policy-enforcement',
    domain: 'Policy enforcement and safety floor',
    summary: 'Strict YAML schema validation, unified decision precedence, and immutable core guardrails.',
    status: 'implemented',
    statusLabel: 'Default on',
    controls: [
      'Single-document YAML loader rejects unknown fields, wrong types, duplicate documents, and non-finite numbers.',
      'Unified precedence order enforces KILL_SWITCH > CONTAIN > BLOCK > REQUIRE_APPROVAL > WARN > ALLOW.',
      'Setting enforce: false downgrades mutable BLOCK rules to WARN while keeping safety-floor denials active.',
    ],
    packages: ['internal/config', 'internal/enforce', 'internal/decision', 'internal/rules'],
    limitation:
      'Non-loopback fetch and forward listeners emit warnings rather than failing validation; protect them with network policy or firewall rules.',
    sourceLabel: 'docs/configuration.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/configuration.md',
  },
  {
    id: 'approvals',
    domain: 'Approval workflows',
    summary: 'Single-use operator approvals cryptographically bound to the specific action context.',
    status: 'opt-in',
    statusLabel: 'Opt-in',
    controls: [
      'Binds approval IDs with length-delimited SHA-256 over session, agent, transport, action, target, canonical args digest, and policy hash.',
      'Rejects missing, expired, denied, mismatched, or replayed approval IDs (approval_replay).',
      'Managed through the authenticated Admin API (/api/v1/approvals) and watchman approve CLI.',
    ],
    packages: ['internal/approval', 'internal/enforce/admin_api.go'],
    limitation:
      'Requires explicit enablement and a configured bearer token (Admin API returns 503 otherwise). Confirmation codes stay off caller responses.',
    sourceLabel: 'docs/integration-examples.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/integration-examples.md',
  },
  {
    id: 'killswitch-containment',
    domain: 'Kill switch and containment',
    summary: 'Global, per-agent, and per-session emergency stops with active connection teardown.',
    status: 'opt-in',
    statusLabel: 'Opt-in',
    controls: [
      'Global kill switch supports config, authenticated Admin API, SIGUSR1, and sentinel files.',
      'Bounded containment clamps duration to max_duration_seconds and prevents cross-transport evasion for tracked sessions.',
      'Shared ConnRegistry terminates active WebSocket relays, CONNECT tunnels, SSE streams, and tracked subprocesses.',
    ],
    packages: ['internal/killswitch', 'internal/containment', 'internal/enforce'],
    limitation:
      'Emergency precedence overrides fail_closed evidence delivery so an unreachable sink never prevents a kill switch or containment stop.',
    sourceLabel: 'docs/security-model.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/security-model.md',
  },
  {
    id: 'subprocess-supervision',
    domain: 'Subprocess supervision',
    summary: 'Workspace checks, sanitized environment variables, and OS-specific process controls.',
    status: 'conditional',
    statusLabel: 'Platform conditional',
    controls: [
      'Linux: Setpgid, PR_SET_PDEATHSIG, and per-PID prlimit64 resource limits.',
      'macOS: Setpgid process-group teardown and optional Seatbelt (/usr/bin/sandbox-exec) filesystem profiles.',
      'Windows: Win32 Job Objects (KILL_ON_JOB_CLOSE) and optional memory limits; inspect active capabilities via watchman sandbox probe.',
    ],
    packages: ['internal/process'],
    limitation:
      'Landlock, seccomp, and user namespaces are not applied by Watchman. Seatbelt is not a network sandbox, and js/wasm cannot spawn subprocesses.',
    sourceLabel: 'docs/platform-support.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/platform-support.md',
  },
  {
    id: 'evidence-audit',
    domain: 'Evidence and audit integrity',
    summary: 'Canonical receipts, hash-chained flight recorder, signed checkpoints, and offline verifier.',
    status: 'implemented',
    statusLabel: 'Default on',
    controls: [
      'schema_version: 1 canonical JSON receipts with Ed25519 signing (purpose: receipt-signing) and domain separation.',
      'Append-only JSONL segments with monotonic sequences, dual hash chains, strict decode checks, and optional signed checkpoints.',
      'Offline watchman evidence verify distinguishes VALID, INVALID, INCOMPLETE, UNTRUSTED, and UNSUPPORTED.',
    ],
    packages: ['internal/receipt', 'internal/flightrecorder', 'internal/evidence', 'internal/signing'],
    limitation:
      'A local attacker holding the private signing key can rewrite the local chain. POSIX file modes and flock are Unix-only; use NTFS ACLs on Windows.',
    sourceLabel: 'docs/evidence-architecture.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/evidence-architecture.md',
  },
];

export const NOT_IMPLEMENTED_NOTES: readonly string[] = [
  'OpenTelemetry export (emit.otlp is rejected by configuration validation)',
  'Kernel-level firewall, eBPF, or network-namespace isolation for child sockets',
  'Landlock, seccomp, and user-namespace confinement on Linux',
  'Independent third-party security audit (current reports are project-authored)',
];
