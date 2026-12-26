import type { VerdictTone } from '../components/ui';
import { DEMO_SCENARIOS } from './demoScenarios';

export type ConsoleVerdict =
  | 'ALLOW'
  | 'WARN'
  | 'BLOCK'
  | 'REQUIRE_APPROVAL'
  | 'CONTAIN'
  | 'KILL_SWITCH';

export type ConsoleViewId =
  | 'overview'
  | 'events'
  | 'policies'
  | 'agents'
  | 'evidence'
  | 'remote'
  | 'config'
  | 'system';

export interface ConsoleEventRow {
  readonly id: string;
  readonly seq: number;
  readonly source: 'demo_fixture' | 'docs_fixture' | 'modelled_lifecycle';
  readonly relativeLabel: string;
  readonly agentId: string;
  readonly sessionId: string;
  readonly transport: string;
  readonly operation: string;
  readonly target: string;
  readonly verdict: ConsoleVerdict;
  readonly tone: VerdictTone;
  readonly reasonCode: string;
  readonly layer: string;
  readonly httpStatus: string;
  readonly upstream: string;
  readonly inspectionScope: string;
  readonly payload: string;
  readonly receiptJson: string;
  readonly headers: readonly { readonly name: string; readonly value: string }[];
  readonly summary: string;
}

export interface AgentSessionRow {
  readonly id: string;
  readonly agentId: string;
  readonly transport: string;
  readonly listener: string;
  readonly streamKind: 'SSE' | 'WebSocket' | 'CONNECT' | 'MCP HTTP' | 'stdio';
  readonly networkMode: 'inherit' | 'deny';
  readonly inspectionScope: 'opaque_connect' | 'tls_intercept' | 'mcp_json' | 'stdio_pipe';
  readonly sourceNote: string;
}

export interface PresetSpec {
  readonly id: string;
  readonly filename: string;
  readonly mode: string;
  readonly enforce: boolean;
  readonly responseScan: string;
  readonly mcpInput: string;
  readonly mcpToolPolicy: string;
  readonly sandboxStrict: boolean;
  readonly strictness: number;
  readonly summary: string;
  readonly yaml: string;
}

export interface PlatformCapabilityRow {
  readonly platform: string;
  readonly processGroup: string;
  readonly rlimits: string;
  readonly networkDeny: string;
  readonly fsIsolation: string;
  readonly status: 'Verified locally' | 'Cross-compiled' | 'Limited';
  readonly note: string;
}

export function verdictTone(v: ConsoleVerdict): VerdictTone {
  switch (v) {
    case 'ALLOW': return 'allow';
    case 'WARN': return 'warn';
    case 'BLOCK': return 'block';
    case 'REQUIRE_APPROVAL': return 'approve';
    case 'CONTAIN': return 'contain';
    case 'KILL_SWITCH': return 'killswitch';
  }
}

/**
 * Simulated event ledger built strictly from Watchman's 7 documented local fixtures
 * plus 2 explicitly marked lifecycle illustrations demonstrating CONTAIN and KILL_SWITCH
 * precedence (`internal/decision/decision.go`). Zero live backend stats are invented.
 */
export const CONSOLE_EVENTS: readonly ConsoleEventRow[] = [
  ...DEMO_SCENARIOS.map((sc, idx): ConsoleEventRow => ({
    id: sc.id,
    seq: idx + 1,
    source: sc.group === 'demo' ? 'demo_fixture' : 'docs_fixture',
    relativeLabel: `fixture-${String(idx + 1).padStart(2, '0')}`,
    agentId: sc.group === 'demo' ? 'demo-agent' : 'integration-example',
    sessionId: sc.group === 'demo' ? 'sess-demo-local' : 'sess-docs-example',
    transport: sc.transport,
    operation: sc.transport === 'fetch' ? 'GET /fetch' : `tools/call:${sc.shortTarget}`,
    target: sc.endpoint,
    verdict: sc.verdict,
    tone: sc.tone,
    reasonCode: sc.evidenceReasonCode === '(none)' ? '—' : sc.evidenceReasonCode,
    layer: sc.inspectionLayers[sc.inspectionLayers.length - 1] ?? sc.transport,
    httpStatus: sc.httpStatus,
    upstream: sc.upstreamLabel,
    inspectionScope: sc.transport === 'fetch' ? 'mediated_fetch' : 'mcp_json',
    payload: sc.payload,
    receiptJson: sc.evidenceRecord,
    headers: sc.headers,
    summary: sc.actionSummary,
  })),
  {
    id: 'session-contain-modelled',
    seq: 8,
    source: 'modelled_lifecycle',
    relativeLabel: 'modelled-08',
    agentId: 'demo-agent',
    sessionId: 'sess-demo-local',
    transport: 'websocket',
    operation: 'ws.relay.send',
    target: 'wss://example-upstream.invalid/stream',
    verdict: 'CONTAIN',
    tone: 'contain',
    reasonCode: 'session_contained',
    layer: 'internal/containment',
    httpStatus: 'WS 1008',
    upstream: 'Tracked stream closed',
    inspectionScope: 'tls_intercept',
    payload: `{
  "note": "Modelled lifecycle illustration (not from examples/demo)",
  "action": "contain_session",
  "max_duration_seconds": 300,
  "cross_transport_block": true
}`,
    receiptJson: `{
  "schema_version": 2,
  "action_category": "containment_lifecycle",
  "verdict": "CONTAIN",
  "outcome": "contained",
  "reason_code": "session_contained",
  "receipt_hash": "example-placeholder-not-real-sha256"
}`,
    headers: [{ name: 'X-Watchman-Block-Reason', value: 'session_contained' }],
    summary:
      'Modelled rank-2 precedence state: blocks a contained session across tracked transports up to max_duration_seconds.',
  },
  {
    id: 'kill-switch-modelled',
    seq: 9,
    source: 'modelled_lifecycle',
    relativeLabel: 'modelled-09',
    agentId: 'runtime-global',
    sessionId: 'all-tracked',
    transport: 'sse',
    operation: 'ConnRegistry.CloseAll',
    target: 'Active SSE / WS / CONNECT / MCP streams',
    verdict: 'KILL_SWITCH',
    tone: 'killswitch',
    reasonCode: 'kill_switch',
    layer: 'internal/killswitch',
    httpStatus: 'Terminated',
    upstream: 'stream_cancelled / partial_forwarded',
    inspectionScope: 'conn_registry',
    payload: `{
  "note": "Modelled lifecycle illustration (Phase 16 T-08 behavior)",
  "triggers": ["config", "admin_api", "SIGUSR1", "sentinel_file"],
  "overrides_evidence_fail_closed": true
}`,
    receiptJson: `{
  "schema_version": 2,
  "action_category": "killswitch_lifecycle",
  "verdict": "KILL_SWITCH",
  "outcome": "kill_switched",
  "reason_code": "kill_switch",
  "receipt_hash": "example-placeholder-not-real-sha256"
}`,
    headers: [{ name: 'X-Watchman-Block-Reason', value: 'kill_switch' }],
    summary:
      'Modelled rank-1 emergency stop: overrides all other rules and fail_closed evidence pauses, tearing down every tracked connection.',
  },
];

export const SIMULATED_SESSIONS: readonly AgentSessionRow[] = [
  {
    id: 'sess-demo-mcp',
    agentId: 'demo-agent',
    transport: 'mcp_http',
    listener: '127.0.0.1:8889/mcp',
    streamKind: 'MCP HTTP',
    networkMode: 'inherit',
    inspectionScope: 'mcp_json',
    sourceNote: 'examples/demo/agent.py',
  },
  {
    id: 'sess-demo-sse',
    agentId: 'mcp-bridge-client',
    transport: 'sse',
    listener: '127.0.0.1:8889/mcp (SSE)',
    streamKind: 'SSE',
    networkMode: 'inherit',
    inspectionScope: 'mcp_json',
    sourceNote: 'Modelled ConnRegistry slot (Phase 16 T-08)',
  },
  {
    id: 'sess-connect-opaque',
    agentId: 'coding-assistant',
    transport: 'connect',
    listener: '127.0.0.1:8888 (CONNECT)',
    streamKind: 'CONNECT',
    networkMode: 'inherit',
    inspectionScope: 'opaque_connect',
    sourceNote: 'Default opaque CONNECT (R-02)',
  },
  {
    id: 'sess-stdio-denied',
    agentId: 'sandboxed-worker',
    transport: 'stdio',
    listener: 'watchman mcp proxy (stdio)',
    streamKind: 'stdio',
    networkMode: 'deny',
    inspectionScope: 'stdio_pipe',
    sourceNote: 'Opt-in sandbox.network_mode: deny (Phase 16)',
  },
];

export const SAFETY_FLOOR_INVARIANTS: readonly {
  readonly control: string;
  readonly whenEnforceFalse: string;
  readonly reasonCode: string;
}[] = [
  {
    control: 'Cloud metadata SSRF (169.254.169.254, IPv6/mapped)',
    whenEnforceFalse: 'Still BLOCKED',
    reasonCode: 'ssrf_metadata',
  },
  {
    control: 'DNS rebinding & post-resolution IP pinning',
    whenEnforceFalse: 'Still BLOCKED',
    reasonCode: 'ssrf_dns_rebind',
  },
  {
    control: 'Malformed JSON-RPC / ambiguous HTTP framing',
    whenEnforceFalse: 'Still BLOCKED',
    reasonCode: 'mcp_parse_error / bad_request',
  },
  {
    control: 'Core DLP credential signatures & redaction',
    whenEnforceFalse: 'Still ENFORCED',
    reasonCode: 'dlp_match',
  },
  {
    control: 'Missing TLS CA cache when interception enabled',
    whenEnforceFalse: 'Fails CLOSED',
    reasonCode: 'tls_handshake_failed',
  },
  {
    control: 'Kill switch & bounded containment precedence',
    whenEnforceFalse: 'Always ACTIVE',
    reasonCode: 'kill_switch / session_contained',
  },
];

/**
 * Verbatim core excerpts from the 7 real YAML presets in `configs/*.yaml`.
 */
export const REPO_PRESETS: readonly PresetSpec[] = [
  {
    id: 'balanced',
    filename: 'configs/balanced.yaml',
    mode: 'balanced',
    enforce: true,
    responseScan: 'warn',
    mcpInput: 'warn (parse_error: block)',
    mcpToolPolicy: 'default (not set)',
    sandboxStrict: false,
    strictness: 42,
    summary: 'Capability separation: route agent egress through Watchman with monitored browsing and safety floor active.',
    yaml: `version: 1
mode: balanced
enforce: true
explain_blocks: false

api_allowlist:
  - "*.anthropic.com"
  - "*.openai.com"
  - "github.com"
  - "*.github.com"
  - "*.githubusercontent.com"
  - "registry.npmjs.org"

fetch_proxy:
  listen: "127.0.0.1:8888"
  timeout_seconds: 30
  max_response_mb: 10
  monitoring:
    entropy_threshold: 4.5
    max_requests_per_minute: 60
    scan_nested_urls: true

request_body_scanning:
  enabled: true
  action: warn
response_scanning:
  enabled: true
  action: warn
dlp:
  enabled: true
  scan_env: true
  include_defaults: true
  card_bare_action: block
mcp_input_scanning:
  enabled: true
  action: warn
  on_parse_error: block
mcp_tool_scanning:
  enabled: true
  action: warn
  new_tool_admission: admit
  detect_drift: true
flight_recorder:
  enabled: true
  redact: true
  sign_checkpoints: true
  checkpoint_interval: 1000`,
  },
  {
    id: 'strict',
    filename: 'configs/strict.yaml',
    mode: 'strict',
    enforce: true,
    responseScan: 'block',
    mcpInput: 'block (parse_error: block)',
    mcpToolPolicy: 'default_action: ask',
    sandboxStrict: false,
    strictness: 86,
    summary: 'Allowlist-only egress with blocking on detection surfaces, withheld new tools, and approval-gated MCP calls.',
    yaml: `version: 1
mode: strict
enforce: true
explain_blocks: false

fetch_proxy:
  listen: "127.0.0.1:8888"
  timeout_seconds: 20
  max_response_mb: 5
  monitoring:
    max_url_length: 4096
    entropy_threshold: 4.0
    max_requests_per_minute: 30

request_body_scanning:
  enabled: true
  action: block
  header_mode: all
  content_entropy_action: block
response_scanning:
  enabled: true
  action: block
mcp_input_scanning:
  enabled: true
  action: block
  on_parse_error: block
mcp_tool_scanning:
  enabled: true
  action: block
  new_tool_admission: withhold
  detect_drift: true
mcp_tool_policy:
  enabled: true
  default_action: ask
adaptive_enforcement:
  enabled: true
  level_duration_seconds: 600
flight_recorder:
  enabled: true
  require_receipts: true
  redact: true
  sign_checkpoints: true
  checkpoint_interval: 500`,
  },
  {
    id: 'audit',
    filename: 'configs/audit.yaml',
    mode: 'audit',
    enforce: false,
    responseScan: 'warn',
    mcpInput: 'warn (parse_error: warn)',
    mcpToolPolicy: 'default (not set)',
    sandboxStrict: false,
    strictness: 20,
    summary: 'Evaluation posture: enforce: false downgrades ordinary findings to warnings while keeping core safety blocks on.',
    yaml: `version: 1
mode: audit
enforce: false
explain_blocks: true

fetch_proxy:
  listen: "127.0.0.1:8888"
  timeout_seconds: 30
  max_response_mb: 10
  monitoring:
    max_requests_per_minute: 120

request_body_scanning:
  enabled: true
  action: warn
response_scanning:
  enabled: true
  action: warn
dlp:
  enabled: true
  scan_env: true
  include_defaults: true
  card_bare_action: warn
mcp_input_scanning:
  enabled: true
  action: warn
  on_parse_error: warn
mcp_tool_scanning:
  enabled: true
  action: warn
  new_tool_admission: admit
  detect_drift: true
flight_recorder:
  enabled: true
  redact: true
  sign_checkpoints: true`,
  },
  {
    id: 'hostile-model',
    filename: 'configs/hostile-model.yaml',
    mode: 'strict',
    enforce: true,
    responseScan: 'block',
    mcpInput: 'block (parse_error: block)',
    mcpToolPolicy: 'default_action: block',
    sandboxStrict: true,
    strictness: 100,
    summary: 'High-assurance lockdown assuming untrusted model outputs: tool chains, A2A drift, Browser Shield, Airlock, strict sandbox.',
    yaml: `version: 1
mode: strict
enforce: true
explain_blocks: false

api_allowlist:
  - "api.vendor.example"

websocket_proxy:
  enabled: true
  max_message_bytes: 262144
  allow_binary_frames: false
  strip_compression: true
  origin_policy: rewrite
mcp_tool_policy:
  enabled: true
  default_action: block
mcp_session_binding:
  enabled: true
  max_sessions: 32
tool_chain_detection:
  enabled: true
  action: block
  max_gap: 2
a2a_scanning:
  enabled: true
  action: block
  scan_agent_cards: true
  detect_card_drift: true
browser_shield:
  enabled: true
  strictness: strict
airlock:
  enabled: true
  triggers:
    on_elevated: soft
    on_high: hard
    on_critical: hard
sandbox:
  enabled: true
  strict: true
flight_recorder:
  enabled: true
  require_receipts: true
  checkpoint_interval: 100`,
  },
  {
    id: 'claude-code',
    filename: 'configs/claude-code.yaml',
    mode: 'balanced',
    enforce: true,
    responseScan: 'block',
    mcpInput: 'block (parse_error: block)',
    mcpToolPolicy: 'default (not set)',
    sandboxStrict: false,
    strictness: 68,
    summary: 'Coding-agent YAML allowlist for Anthropic, GitHub, npm, PyPI, and Go proxy ecosystems with blocking MCP/response scans.',
    yaml: `version: 1
mode: balanced
enforce: true
explain_blocks: true

api_allowlist:
  - "*.anthropic.com"
  - "github.com"
  - "*.github.com"
  - "*.githubusercontent.com"
  - "registry.npmjs.org"
  - "pypi.org"
  - "files.pythonhosted.org"
  - "proxy.golang.org"
  - "sum.golang.org"

request_body_scanning:
  enabled: true
  action: block
response_scanning:
  enabled: true
  action: block
mcp_input_scanning:
  enabled: true
  action: block
  on_parse_error: block
mcp_tool_scanning:
  enabled: true
  action: block
  new_tool_admission: withhold
  detect_drift: true`,
  },
  {
    id: 'cursor',
    filename: 'configs/cursor.yaml',
    mode: 'balanced',
    enforce: true,
    responseScan: 'block',
    mcpInput: 'block (parse_error: block)',
    mcpToolPolicy: 'default (not set)',
    sandboxStrict: false,
    strictness: 68,
    summary: 'IDE coding-agent YAML allowlist covering Cursor APIs, Anthropic, OpenAI, GitHub, npm, and PyPI.',
    yaml: `version: 1
mode: balanced
enforce: true
explain_blocks: true

api_allowlist:
  - "*.cursor.sh"
  - "*.cursorapi.com"
  - "*.anthropic.com"
  - "*.openai.com"
  - "github.com"
  - "*.github.com"
  - "*.githubusercontent.com"
  - "registry.npmjs.org"
  - "pypi.org"

request_body_scanning:
  enabled: true
  action: block
response_scanning:
  enabled: true
  action: block
mcp_input_scanning:
  enabled: true
  action: block
  on_parse_error: block
mcp_tool_scanning:
  enabled: true
  action: block
  new_tool_admission: withhold
  detect_drift: true`,
  },
  {
    id: 'generic-agent',
    filename: 'configs/generic-agent.yaml',
    mode: 'balanced',
    enforce: true,
    responseScan: 'warn',
    mcpInput: 'warn (parse_error: block)',
    mcpToolPolicy: 'default (not set)',
    sandboxStrict: false,
    strictness: 50,
    summary: 'General onboarding YAML preset covering Anthropic, OpenAI, Gemini API, GitHub, and npm.',
    yaml: `version: 1
mode: balanced
enforce: true
explain_blocks: false

api_allowlist:
  - "*.anthropic.com"
  - "*.openai.com"
  - "generativelanguage.googleapis.com"
  - "github.com"
  - "*.github.com"
  - "registry.npmjs.org"

request_body_scanning:
  enabled: true
  action: warn
response_scanning:
  enabled: true
  action: warn
mcp_input_scanning:
  enabled: true
  action: warn
  on_parse_error: block
mcp_tool_scanning:
  enabled: true
  action: warn
  new_tool_admission: admit
  detect_drift: true`,
  },
];

export const PLATFORM_CAPABILITIES: readonly PlatformCapabilityRow[] = [
  {
    platform: 'macOS (darwin/arm64)',
    processGroup: 'Setpgid teardown',
    rlimits: 'Not applied',
    networkDeny: 'Seatbelt (deny network*)',
    fsIsolation: 'Optional Seatbelt profile',
    status: 'Verified locally',
    note: 'Phase 16 direct-child bypass & deny tests executed live on darwin/arm64.',
  },
  {
    platform: 'Linux (linux/amd64)',
    processGroup: 'Setpgid + PR_SET_PDEATHSIG',
    rlimits: 'Pre-exec helper setrlimit (F22-05)',
    networkDeny: 'CLONE_NEWNET (needs privilege)',
    fsIsolation: 'No Landlock / seccomp / userns',
    status: 'Cross-compiled',
    note: 'Pre-exec helper & namespace tests require native Linux CI execution.',
  },
  {
    platform: 'Windows (windows/amd64)',
    processGroup: 'CREATE_SUSPENDED + Job Object',
    rlimits: 'Job memory cap (optional)',
    networkDeny: 'ErrUnsupported (fails closed)',
    fsIsolation: 'NTFS ACLs (no POSIX mode/flock)',
    status: 'Cross-compiled',
    note: 'Gap T-14 remains open until native Windows runtime tests execute.',
  },
  {
    platform: 'JS / WASM (js/wasm)',
    processGroup: 'Unavailable',
    rlimits: 'Unavailable',
    networkDeny: 'ErrUnsupported',
    fsIsolation: 'No POSIX mode enforcement',
    status: 'Limited',
    note: 'Library/compilation target only; subprocess execution unsupported.',
  },
];
