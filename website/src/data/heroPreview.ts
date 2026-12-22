import type { VerdictTone } from '../components/ui';

export type HeroPreviewStage = 'request' | 'inspect' | 'policy' | 'record';

export interface HeroPreviewCase {
  readonly id: 'allow' | 'block' | 'approve';
  readonly tabLabel: string;
  readonly verdict: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
  readonly tone: VerdictTone;
  readonly httpStatus: string;
  readonly endpoint: string;
  readonly actionSummary: string;
  readonly activeStage: HeroPreviewStage;
  readonly reasonHeader: string;
  readonly layer: string;
  readonly upstream: string;
  readonly receiptNote: string;
  readonly sourceLabel: string;
  readonly sourceUrl: string;
}

export const HERO_PIPELINE_STAGES: readonly { id: HeroPreviewStage; label: string }[] = [
  { id: 'request', label: 'Request' },
  { id: 'inspect', label: 'Inspect' },
  { id: 'policy', label: 'Policy' },
  { id: 'record', label: 'Record' },
];

/**
 * Three documented local fixture cases for the hero illustrative preview.
 * Preserves exact distinction between examples/demo/README.md and docs/integration-examples.md.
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
    activeStage: 'policy',
    reasonHeader: 'tool_policy_deny',
    layer: 'mcp_tool_policy',
    upstream: 'Not called',
    receiptNote: 'schema_version: 1 (Ed25519 shape, illustrative)',
    sourceLabel: 'examples/demo/README.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/examples/demo/README.md',
  },
  {
    id: 'allow',
    tabLabel: 'Allow',
    verdict: 'ALLOW',
    tone: 'allow',
    httpStatus: 'HTTP 200',
    endpoint: 'POST /mcp',
    actionSummary: 'tools/call("search")',
    activeStage: 'record',
    reasonHeader: 'None',
    layer: 'mcp_tool_policy',
    upstream: 'Forwarded to fixture',
    receiptNote: 'schema_version: 1 (Ed25519 shape, illustrative)',
    sourceLabel: 'examples/demo/README.md',
    sourceUrl: 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/examples/demo/README.md',
  },
  {
    id: 'approve',
    tabLabel: 'Approve',
    verdict: 'REQUIRE_APPROVAL',
    tone: 'approve',
    httpStatus: 'HTTP 403',
    endpoint: 'POST /mcp',
    actionSummary: 'tools/call("ask_tool")',
    activeStage: 'policy',
    reasonHeader: 'approval_required',
    layer: 'mcp_tool_policy',
    upstream: 'Held pending single-use grant',
    receiptNote: 'X-Watchman-Approval-ID issued (illustrative)',
    sourceLabel: 'docs/integration-examples.md',
    sourceUrl:
      'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/integration-examples.md',
  },
];
