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

export const QUICK_START_COMMANDS = `# 1. Build from source (Go 1.26+, CI uses go1.26.12)
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git
cd WatchmanAI
go build -trimpath -o watchman ./cmd/watchman
./watchman version

# 2. Generate and validate a starter policy
./watchman generate config --preset balanced -o watchman.yaml
./watchman check --config watchman.yaml

# 3. Run offline checks (no network traffic)
./watchman test --config watchman.yaml --fail-on-gap
./watchman explain http://169.254.169.254/latest/meta-data/

# 4. Start the local proxy or try the 5-case MCP example
./watchman run --config watchman.yaml --forward --ws
# or: ./examples/demo/run.sh`;

export const DOC_GROUPS: readonly DocLinkGroup[] = [
  {
    title: 'Start here',
    links: [
      {
        label: 'Installation',
        detail: 'Requirements, source build, and PATH setup.',
        href: `${BLOB_BASE}/docs/installation.md`,
      },
      {
        label: 'Quick start',
        detail: 'Generate a config, check it, and run locally.',
        href: `${BLOB_BASE}/docs/quick-start.md`,
      },
      {
        label: 'Configuration',
        detail: 'YAML fields, presets, and validation rules.',
        href: `${BLOB_BASE}/docs/configuration.md`,
      },
      {
        label: 'CLI reference',
        detail: 'Subcommands, flags, and exit codes.',
        href: `${BLOB_BASE}/docs/cli.md`,
      },
    ],
  },
  {
    title: 'Understand the boundary',
    links: [
      {
        label: 'Architecture',
        detail: 'Packages, listeners, and request pipeline.',
        href: `${BLOB_BASE}/docs/architecture.md`,
      },
      {
        label: 'Security model',
        detail: 'Safety floor, trust boundaries, and trade-offs.',
        href: `${BLOB_BASE}/docs/security-model.md`,
      },
      {
        label: 'Known limitations',
        detail: 'What Watchman does not cover today.',
        href: `${BLOB_BASE}/docs/known-limitations.md`,
      },
      {
        label: 'Platform support',
        detail: 'Linux, macOS, Windows, and js/wasm differences.',
        href: `${BLOB_BASE}/docs/platform-support.md`,
      },
    ],
  },
  {
    title: 'Integrate, test, and contribute',
    links: [
      {
        label: 'MCP integration',
        detail: 'Stdio, HTTP/SSE, WebSocket, and baseline checks.',
        href: `${BLOB_BASE}/docs/mcp-integration.md`,
      },
      {
        label: 'Evidence verification',
        detail: 'Offline verifier states and remote receipts.',
        href: `${BLOB_BASE}/docs/evidence-verification.md`,
      },
      {
        label: 'Security testing',
        detail: 'Offline vectors and how to test policies.',
        href: `${BLOB_BASE}/docs/security-testing.md`,
      },
      {
        label: 'Contributing',
        detail: 'How to propose fixes and open pull requests.',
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
