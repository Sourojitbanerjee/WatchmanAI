import type { VerdictTone } from '../components/ui';
import type { SyntaxLanguage } from '../lib/syntax';

export type HeroPreviewStage = 'request' | 'inspect' | 'policy' | 'record';

export interface HeroStageSnippet {
  readonly label: string;
  readonly summary: string;
  readonly lang: SyntaxLanguage;
  readonly code: string;
}

export interface HeroPreviewCase {
  readonly id: 'allow' | 'block' | 'approve';
  readonly tabLabel: string;
  readonly verdict: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
  readonly tone: VerdictTone;
  readonly httpStatus: string;
  readonly endpoint: string;
  readonly actionSummary: string;
  readonly defaultStage: HeroPreviewStage;
  readonly reasonHeader: string;
  readonly layer: string;
  readonly upstream: string;
  readonly receiptNote: string;
  readonly gateStateLabel: string;
  readonly sourceLabel: string;
  readonly sourceUrl: string;
  readonly stages: Record<HeroPreviewStage, HeroStageSnippet>;
}

export const HERO_PIPELINE_STAGES: readonly { id: HeroPreviewStage; index: string; label: string }[] = [
  { id: 'request', index: '01', label: 'Request' },
  { id: 'inspect', index: '02', label: 'Inspect' },
  { id: 'policy', index: '03', label: 'Policy' },
  { id: 'record', index: '04', label: 'Record' },
];

/**
 * Three documented local fixture cases for the hero illustrative preview.
 * Updated to match Receipt Schema v2 (`internal/receipt/receipt.go: CurrentSchemaVersion = 2`).
 * No live backend calls, fabricated hashes, or claimed cryptographic signatures are rendered here.
 */
export const HERO_PREVIEW_CASES: readonly HeroPreviewCase[] = [
  {
    id: 'block',
    tabLabel: 'Block',
    verdict: 'BLOCK',
    tone: 'block',
    httpStatus: 'HTTP 403',
    endpoint: 'POST /mcp',
    actionSummary: 'tools/call("dangerous_tool")',
    defaultStage: 'policy',
    reasonHeader: 'tool_policy_deny',
    layer: 'mcp_tool_policy',
    upstream: 'Not called',
    receiptNote: 'Receipt v2 shape · Ed25519',
    gateStateLabel: 'Stopped at boundary',
    sourceLabel: 'examples/demo/README.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/examples/demo/README.md',
    stages: {
      request: {
        label: 'Intercepted MCP JSON-RPC call',
        summary: 'Agent calls dangerous_tool via Watchman listener 127.0.0.1:8889/mcp.',
        lang: 'json',
        code: `{
  "method": "tools/call",
  "params": { "name": "dangerous_tool", "arguments": { "target": "fixture-only" } }
}`,
      },
      inspect: {
        label: 'Checks run before dispatch',
        summary: 'Strict JSON-RPC framing and DLP pass; tool name is queued for policy match.',
        lang: 'yaml',
        code: `jsonrpc_framing: pass
mcp_input_dlp: pass
tool_policy_match: "^dangerous_tool$"  # matched`,
      },
      policy: {
        label: 'Deterministic deny emitted',
        summary: 'Rule ^dangerous_tool$ forces action: block before any upstream socket opens.',
        lang: 'http',
        code: `HTTP/1.1 403 Forbidden
X-Watchman-Block-Reason: tool_policy_deny
X-Watchman-Block-Reason-Layer: mcp_tool_policy`,
      },
      record: {
        label: 'Appended to flight recorder (example)',
        summary: 'Illustrative schema v2 receipt written with domain prefix watchman-receipt-core-v2.',
        lang: 'json',
        code: `{
  "schema_version": 2,
  "verdict": "BLOCK",
  "outcome": "blocked",
  "reason_code": "tool_policy_deny",
  "receipt_hash": "placeholder-not-real-sha256"
}`,
      },
    },
  },
  {
    id: 'allow',
    tabLabel: 'Allow',
    verdict: 'ALLOW',
    tone: 'allow',
    httpStatus: 'HTTP 200',
    endpoint: 'POST /mcp',
    actionSummary: 'tools/call("search")',
    defaultStage: 'record',
    reasonHeader: 'None',
    layer: 'mcp_tool_policy',
    upstream: 'Forwarded to local fixture',
    receiptNote: 'Receipt v2 shape · Ed25519',
    gateStateLabel: 'Passed to upstream',
    sourceLabel: 'examples/demo/README.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/examples/demo/README.md',
    stages: {
      request: {
        label: 'Intercepted MCP JSON-RPC call',
        summary: 'Agent invokes benign search tool through the Watchman MCP HTTP listener.',
        lang: 'json',
        code: `{
  "method": "tools/call",
  "params": { "name": "search", "arguments": { "query": "watchman local fixture" } }
}`,
      },
      inspect: {
        label: 'Arguments & response scanned',
        summary: 'Input framing, DLP checks, and returned content scan report zero findings.',
        lang: 'yaml',
        code: `jsonrpc_framing: pass
mcp_input_dlp: pass
response_scanning: pass`,
      },
      policy: {
        label: 'Default policy permits call',
        summary: 'No deny or warn rule matches search; default_action: allow applies.',
        lang: 'yaml',
        code: `mcp_tool_policy:
  enabled: true
  default_action: allow`,
      },
      record: {
        label: 'Appended to flight recorder (example)',
        summary: 'Illustrative schema v2 receipt records outcome allowed with Ed25519 shape.',
        lang: 'json',
        code: `{
  "schema_version": 2,
  "verdict": "ALLOW",
  "outcome": "allowed",
  "requested_operation": "tools/call:search",
  "receipt_hash": "placeholder-not-real-sha256"
}`,
      },
    },
  },
  {
    id: 'approve',
    tabLabel: 'Approve',
    verdict: 'REQUIRE_APPROVAL',
    tone: 'approve',
    httpStatus: 'HTTP 403',
    endpoint: 'POST /mcp',
    actionSummary: 'tools/call("ask_tool")',
    defaultStage: 'policy',
    reasonHeader: 'approval_required',
    layer: 'mcp_tool_policy',
    upstream: 'Held for one-time grant',
    receiptNote: 'Issues X-Watchman-Approval-ID',
    gateStateLabel: 'Held for operator',
    sourceLabel: 'docs/integration-examples.md',
    sourceUrl:
      'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/integration-examples.md',
    stages: {
      request: {
        label: 'Intercepted MCP JSON-RPC call',
        summary: 'Agent calls ask_tool under a policy requiring explicit human approval.',
        lang: 'json',
        code: `{
  "method": "tools/call",
  "params": { "name": "ask_tool", "arguments": {} }
}`,
      },
      inspect: {
        label: 'Request bound to SHA-256 context',
        summary: 'Approval ID binds session, agent, transport, action, target, args, and policy hash.',
        lang: 'yaml',
        code: `approval_binding: sha256_context
single_use: true
replay_behavior: block  # approval_replay`,
      },
      policy: {
        label: 'Held pending operator grant',
        summary: 'Rule ^ask_tool$ emits REQUIRE_APPROVAL (rank 4) and fails closed.',
        lang: 'http',
        code: `HTTP/1.1 403 Forbidden
X-Watchman-Block-Reason: approval_required
X-Watchman-Approval-ID: <issued-approval-id>`,
      },
      record: {
        label: 'Appended to flight recorder (example)',
        summary: 'Illustrative schema v2 receipt logs approval_required prior to any grant.',
        lang: 'json',
        code: `{
  "schema_version": 2,
  "verdict": "REQUIRE_APPROVAL",
  "outcome": "approval_required",
  "reason_code": "approval_required",
  "receipt_hash": "placeholder-not-real-sha256"
}`,
      },
    },
  },
];
