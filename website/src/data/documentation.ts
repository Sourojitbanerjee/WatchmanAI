export interface DocLinkItem {
  readonly label: string;
  readonly detail: string;
  readonly href: string;
}

export interface DocLinkGroup {
  readonly title: string;
  readonly links: readonly DocLinkItem[];
}

const BLOB_BASE = 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main';

export const QUICK_START_COMMANDS = `# 1. Install v0.2.0 with Go 1.26+ (5 direct deps)
go install github.com/Sourojitbanerjee/WatchmanAI/cmd/watchman@v0.2.0
watchman version

# 2. Wrap any AI agent behind an ephemeral loopback proxy
watchman wrap -- claude
# or enforce Linux kernel confinement:
watchman wrap --landlock --seccomp --workspace . -- python agent.py

# 3. Run the zero-network posture audit & attack benchmark
watchman doctor --strict
go run ./cmd/watchman-bench`;

export const DOC_GROUPS: readonly DocLinkGroup[] = [
  {
    title: 'Start here',
    links: [
      {
        label: 'v0.2.0 Release & Checksums',
        detail: 'Signed binaries, CycloneDX 1.6 SBOMs, and OCI archive.',
        href: 'https://github.com/Sourojitbanerjee/WatchmanAI/releases/tag/v0.2.0',
      },
      {
        label: 'Installation',
        detail: 'Prebuilt archives, go install, Docker, and Helm chart.',
        href: `${BLOB_BASE}/docs/installation.md`,
      },
      {
        label: 'Configuration',
        detail: 'YAML fields, budgets, contracts, OTLP, and validation.',
        href: `${BLOB_BASE}/docs/configuration.md`,
      },
      {
        label: 'CLI reference',
        detail: 'wrap, scan-api, pq, contract, doctor, discover, and exit codes.',
        href: `${BLOB_BASE}/docs/cli.md`,
      },
    ],
  },
  {
    title: 'Cryptography & boundary',
    links: [
      {
        label: 'Cryptography architecture',
        detail: 'ML-KEM HPKE, SLH-DSA-SHAKE-128f, and RFC 9162 Merkle proofs.',
        href: `${BLOB_BASE}/docs/cryptography.md`,
      },
      {
        label: 'Security model',
        detail: 'Safety floor, trust boundaries, and trade-offs.',
        href: `${BLOB_BASE}/docs/security-model.md`,
      },
      {
        label: 'OWASP Agentic mapping',
        detail: 'ASI01–ASI10 control coverage and honest boundaries.',
        href: `${BLOB_BASE}/docs/compliance/owasp-agentic-mapping.md`,
      },
      {
        label: 'Platform support',
        detail: 'Linux Landlock/seccomp, macOS Seatbelt, Windows JobObject.',
        href: `${BLOB_BASE}/docs/platform-support.md`,
      },
    ],
  },
  {
    title: 'Verify & integrate',
    links: [
      {
        label: 'MCP integration',
        detail: 'Stdio, HTTP/SSE, WebSocket, control-file guards, integrity.',
        href: `${BLOB_BASE}/docs/mcp-integration.md`,
      },
      {
        label: 'Evidence verification',
        detail: 'DSSE v1, Merkle consistency, WASM verifier, evidence serve.',
        href: `${BLOB_BASE}/docs/evidence-verification.md`,
      },
      {
        label: 'Machine-readable specs',
        detail: 'product-facts.json, llms.txt, and JSON Schemas.',
        href: '/.well-known/product-facts.json',
      },
      {
        label: 'Contributing',
        detail: 'Pure Apache-2.0 governance and pull-request guide.',
        href: `${BLOB_BASE}/CONTRIBUTING.md`,
      },
    ],
  },
];

export const CONTRIBUTING_URL = `${BLOB_BASE}/CONTRIBUTING.md`;
export const SECURITY_POLICY_URL = `${BLOB_BASE}/SECURITY.md`;
export const CODE_OF_CONDUCT_URL = `${BLOB_BASE}/CODE_OF_CONDUCT.md`;
export const LICENSE_URL = `${BLOB_BASE}/LICENSE`;
export const README_URL = `${BLOB_BASE}/README.md`;
export const INTEGRATION_EXAMPLES_URL = `${BLOB_BASE}/docs/integration-examples.md`;
