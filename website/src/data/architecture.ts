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
  readonly meaning: string;
}

export const ARCHITECTURE_STAGES: readonly ArchitectureStage[] = [
  {
    id: 'agent',
    index: '01',
    label: 'Agent',
    shortRole: 'Client or tool caller',
    summary:
      'An AI agent, coding client, or tool runner sends an HTTP request, WebSocket frame, MCP call, or A2A message through a configured Watchman listener or stdio pipe.',
    packages: ['examples/demo/agent.py', 'docs/mcp-integration.md'],
    boundaryNote:
      'Traffic only enters Watchman when routed through a listener, bridge, or supervised stdio pipe. Unproxied host calls bypass this boundary.',
  },
  {
    id: 'boundary',
    index: '02',
    label: 'Boundary',
    shortRole: 'Protocol mediation',
    summary:
      'Watchman terminates supported transports, validates HTTP framing, strict JSON keys, nesting depth, Host and Origin headers, and bearer auth on non-loopback MCP listeners.',
    packages: ['internal/proxy', 'internal/protocol', 'internal/jsonscan', 'internal/mcp'],
    boundaryNote:
      'Opaque CONNECT tunnels expose destination, port, and optional SNI metadata unless TLS interception is explicitly enabled with a trusted local CA.',
  },
  {
    id: 'inspection',
    index: '03',
    label: 'Inspection',
    shortRole: 'Content and target checks',
    summary:
      'Normalized inputs pass bounded decoding, SSRF and DNS destination validation, secret and canary DLP checks, entropy analysis, prompt-injection heuristics, and MCP tool checks.',
    packages: ['internal/normalize', 'internal/scanner', 'internal/seedprotect', 'internal/httpstream'],
    boundaryNote:
      'Heuristic scanners can miss novel or obfuscated payloads. Rolling SSE and WebSocket inspection uses a bounded overlap window (default 512 bytes).',
  },
  {
    id: 'policy',
    index: '04',
    label: 'Policy',
    shortRole: 'Deterministic precedence',
    summary:
      'Findings are evaluated against strict single-document YAML policy and unified decision precedence. Detection and enforcement remain separate responsibilities.',
    packages: ['internal/config', 'internal/decision', 'internal/mcp/policy', 'internal/rules'],
    boundaryNote:
      'Immutable safety-floor protections (metadata SSRF, DNS rebinding, parse errors, core DLP, core prompt-injection floor) cannot be weakened by enforce: false.',
  },
  {
    id: 'enforcement',
    index: '05',
    label: 'Enforcement',
    shortRole: 'Allow, deny, or contain',
    summary:
      'Applies the winning decision across mediated transports, rejects unsafe upstream dials before connect(2), enforces single-use approvals, and tears down tracked sessions on kill switch.',
    packages: ['internal/enforce', 'internal/approval', 'internal/containment', 'internal/killswitch'],
    boundaryNote:
      'Kill switch and containment stop tracked relays and subprocess trees, but direct sockets opened by untrusted children require OS or container network isolation.',
  },
  {
    id: 'evidence',
    index: '06',
    label: 'Evidence',
    shortRole: 'Signed audit trail',
    summary:
      'Records redacted canonical receipts into append-only hash-chained JSONL segments with optional Ed25519 signatures, signed checkpoints, and bounded remote delivery queues.',
    packages: ['internal/receipt', 'internal/flightrecorder', 'internal/evidence'],
    boundaryNote:
      'Default evidence.fail_policy is fail_closed. Remote delivery proves transmission, not receiver-side immutability or long-term retention.',
  },
];

export const ENFORCEMENT_PRECEDENCE: readonly PrecedenceLevel[] = [
  {
    rank: 1,
    verdict: 'KILL_SWITCH',
    tone: 'block',
    meaning: 'Global, agent, or session emergency stop; overrides all other decisions.',
  },
  {
    rank: 2,
    verdict: 'CONTAIN',
    tone: 'block',
    meaning: 'Bounded agent or session isolation enforced across tracked transports.',
  },
  {
    rank: 3,
    verdict: 'BLOCK',
    tone: 'block',
    meaning: 'Denies the operation; safety-floor blocks cannot downgrade to warn.',
  },
  {
    rank: 4,
    verdict: 'REQUIRE_APPROVAL',
    tone: 'approve',
    meaning: 'Fails closed until a single-use, SHA-256-bound operator grant is presented.',
  },
  {
    rank: 5,
    verdict: 'WARN',
    tone: 'warn',
    meaning: 'Permits the operation while recording a security warning.',
  },
  {
    rank: 6,
    verdict: 'ALLOW',
    tone: 'allow',
    meaning: 'Permits the inspected operation under active policy.',
  },
];
