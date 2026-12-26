export type ArchitectureStageId =
  | 'agent'
  | 'boundary'
  | 'inspection'
  | 'policy'
  | 'enforcement'
  | 'evidence';

export interface ArchitectureStage {
  readonly id: ArchitectureStageId;
  readonly index: string;
  readonly label: string;
  readonly shortRole: string;
  readonly summary: string;
  readonly packages: readonly string[];
  readonly boundaryNote: string;
}

export interface PrecedenceLevel {
  readonly rank: number;
  readonly verdict: string;
  readonly tone: 'block' | 'warn' | 'approve' | 'allow';
  readonly title: string;
  readonly meaning: string;
}

export const ARCHITECTURE_STAGES: readonly ArchitectureStage[] = [
  {
    id: 'agent',
    index: '01',
    label: 'Agent',
    shortRole: 'Where requests start',
    summary:
      'An AI agent, coding assistant, or tool runner sends a web request, WebSocket message, MCP call, or A2A message through a configured Watchman listener or pipe.',
    packages: ['examples/demo/agent.py', 'docs/mcp-integration.md'],
    boundaryNote:
      'Watchman only sees traffic routed through its listeners, bridges, or stdio pipes. Calls made straight to the network skip this boundary.',
  },
  {
    id: 'boundary',
    index: '02',
    label: 'Boundary',
    shortRole: 'Supported connections',
    summary:
      'Watchman receives supported traffic and checks the basics first: clean HTTP framing, valid JSON structure, allowed Host and Origin headers, and bearer tokens when exposed beyond localhost.',
    packages: ['internal/proxy', 'internal/protocol', 'internal/jsonscan', 'internal/mcp'],
    boundaryNote:
      'Encrypted HTTPS tunnels only expose host, port, and optional SNI metadata unless TLS interception is turned on with a trusted local CA.',
  },
  {
    id: 'inspection',
    index: '03',
    label: 'Inspection',
    shortRole: 'SSRF, DLP & injection',
    summary:
      'Before anything goes forward, Watchman checks destination addresses for SSRF, looks for secrets or canary values, checks entropy, and scans text for known prompt-injection patterns.',
    packages: ['internal/normalize', 'internal/scanner', 'internal/seedprotect', 'internal/httpstream'],
    boundaryNote:
      'Pattern-based checks can miss new or disguised attacks. Streaming inspection checks across adjacent chunks inside a bounded window (512 bytes by default).',
  },
  {
    id: 'policy',
    index: '04',
    label: 'Policy',
    shortRole: 'Checks against your rules',
    summary:
      'Watchman compares what it found against your YAML rules and picks one clear outcome. Finding a warning and deciding to block it are kept separate.',
    packages: ['internal/config', 'internal/decision', 'internal/mcp/policy', 'internal/rules'],
    boundaryNote:
      'Core protections (cloud metadata SSRF, DNS rebinding, parse errors, core DLP, and core prompt-injection rules) stay active even if enforce is set to false.',
  },
  {
    id: 'enforcement',
    index: '05',
    label: 'Enforcement',
    shortRole: 'Allow, hold, or stop',
    summary:
      'Carries out the final decision: forwards safe calls, stops unsafe dials before connecting, holds approval-gated tools for a single-use grant, or cuts tracked active streams via ConnRegistry on a kill switch.',
    packages: ['internal/enforce', 'internal/approval', 'internal/containment', 'internal/killswitch'],
    boundaryNote:
      'Opt-in sandbox.network_mode: deny applies macOS Seatbelt (deny network*) or Linux CLONE_NEWNET and fails closed elsewhere. Default inherit still allows direct child sockets.',
  },
  {
    id: 'evidence',
    index: '06',
    label: 'Evidence',
    shortRole: 'Signed v2 record',
    summary:
      'Saves redacted schema v2 receipts to a lifetime-locked, append-only hash-chained log with optional Ed25519 signatures, signed checkpoints, and fail-closed correction receipts when remote delivery fails.',
    packages: ['internal/receipt', 'internal/flightrecorder', 'internal/evidence'],
    boundaryNote:
      'evidence.fail_policy defaults to fail_closed. Legacy v1 receipts remain verifiable. Remote delivery proves transmission, never receiver-side immutable retention.',
  },
];

export const ENFORCEMENT_PRECEDENCE: readonly PrecedenceLevel[] = [
  {
    rank: 1,
    verdict: 'KILL_SWITCH',
    tone: 'block',
    title: 'Emergency stop',
    meaning: 'Halts a session, an agent, or the whole runtime. Overrides every other rule.',
  },
  {
    rank: 2,
    verdict: 'CONTAIN',
    tone: 'block',
    title: 'Temporary isolation',
    meaning: 'Contains one session or agent across tracked connections for a bounded time.',
  },
  {
    rank: 3,
    verdict: 'BLOCK',
    tone: 'block',
    title: 'Deny the action',
    meaning: 'Stops the request before it proceeds. Core safety blocks cannot downgrade to a warning.',
  },
  {
    rank: 4,
    verdict: 'REQUIRE_APPROVAL',
    tone: 'approve',
    title: 'Wait for a human',
    meaning: 'Holds the action until an authorized operator issues a single-use, bound approval.',
  },
  {
    rank: 5,
    verdict: 'WARN',
    tone: 'warn',
    title: 'Allow with a warning',
    meaning: 'Lets the call continue while recording a visible warning for review.',
  },
  {
    rank: 6,
    verdict: 'ALLOW',
    tone: 'allow',
    title: 'Allow the action',
    meaning: 'Lets the inspected call pass under the active policy.',
  },
];
