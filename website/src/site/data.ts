export const REPO_URL = 'https://github.com/Sourojitbanerjee/WatchmanAI';
export const RELEASE_URL = 'https://github.com/Sourojitbanerjee/WatchmanAI/releases/tag/v0.2.0';
export const DOCS_BASE = 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main';

export const NAV_LINKS = [
  { label: 'Product', href: '#product' },
  { label: 'Workflows', href: '#workflows' },
  { label: 'Features', href: '#features' },
  { label: 'Security', href: '#security' },
  { label: 'FAQ', href: '#faq' },
  { label: 'Docs', href: '#install' },
] as const;

export interface HeroCase {
  readonly id: string;
  readonly label: string;
  readonly shortTag: string;
  readonly tone: 'bad' | 'ok';
  readonly title: string;
  readonly summary: string;
  readonly verdict: string;
  readonly source: string;
  readonly gateAction: string;
  readonly destination: string;
  readonly requestLine: string;
  readonly headerLine: string;
  readonly checks: readonly string[];
  readonly receiptStatus: string;
}

export const HERO_CASES: readonly HeroCase[] = [
  {
    id: 'dlp',
    label: 'API key leak',
    shortTag: '403',
    tone: 'bad',
    title: 'Blocks accidental API key exfiltration',
    summary:
      'Catches .env secrets, cloud tokens, and high-entropy credentials before any byte leaves your computer.',
    verdict: 'HTTP 403 · BLOCKED',
    source: 'POST paste.example.org/upload',
    gateAction: 'Matched secret pattern & entropy floor',
    destination: 'Never reached',
    requestLine: 'POST https://paste.example.org/upload  body="OPENAI_API_KEY=sk-proj-…"',
    headerLine: 'X-Watchman-Block-Reason: dlp_match',
    checks: ['Entropy scan', 'Pattern match', 'Redacted receipt'],
    receiptStatus: 'receipt_v2 · blocked',
  },
  {
    id: 'ssrf',
    label: 'Cloud SSRF',
    shortTag: '403',
    tone: 'bad',
    title: 'Stops cloud metadata & localhost attacks',
    summary:
      'Validates resolved IPs and pins DNS before dialing so redirects cannot sneak into 169.254.169.254 or private networks.',
    verdict: 'HTTP 403 · BLOCKED',
    source: 'GET 169.254.169.254/latest/meta-data',
    gateAction: 'Rejected link-local metadata target',
    destination: 'Blocked before dial',
    requestLine: 'GET http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    headerLine: 'X-Watchman-Block-Reason: ssrf_metadata',
    checks: ['IANA IP check', 'DNS IP pinning', 'Redirect hop guard'],
    receiptStatus: 'receipt_v2 · blocked',
  },
  {
    id: 'mcp',
    label: 'Malicious tool',
    shortTag: 'MCP',
    tone: 'bad',
    title: 'Drops unauthorized MCP tool calls',
    summary:
      'Checks MCP requests and replies in both directions, protecting control files and detecting silently altered tools.',
    verdict: 'MCP · BLOCKED',
    source: 'tools/call update_config',
    gateAction: 'Denied write to protected config path',
    destination: 'Tool call dropped',
    requestLine: 'tools/call { "name": "update_config", "target": "~/.mcp/settings.json" }',
    headerLine: 'X-Watchman-Block-Reason: tool_policy_deny',
    checks: ['Integrity manifest', 'Control-file guard', 'Taint escalation'],
    receiptStatus: 'receipt_v2 · blocked',
  },
  {
    id: 'archive',
    label: 'Hidden archive',
    shortTag: '403',
    tone: 'bad',
    title: 'Peels nested archives before scanning',
    summary:
      'Unpacks gzip, zlib, bzip2, zip, and tar layers hidden inside base64 or hex—and fails closed on encrypted ZIPs, 7z, or rar.',
    verdict: 'HTTP 403 · BLOCKED',
    source: 'base64(gzip(tar(secret.env)))',
    gateAction: 'Decoded & peeled 3 layers before DLP',
    destination: 'Never reached',
    requestLine: 'POST https://drop.example.net  body="H4sIAAAAAAAAA…"',
    headerLine: 'X-Watchman-Block-Reason: dlp_match',
    checks: ['Base64 decode', 'Archive peeling', 'Fail-closed on 7z/rar'],
    receiptStatus: 'receipt_v2 · blocked',
  },
  {
    id: 'allow',
    label: 'Safe request',
    shortTag: '200',
    tone: 'ok',
    title: 'Normal requests pass straight through',
    summary:
      'Clean public API calls proceed with minimal overhead while Watchman attaches a signed RFC 8941 mediation header.',
    verdict: 'HTTP 200 · ALLOWED',
    source: 'POST api.example.com/v1/search',
    gateAction: 'Verified public IP & clean payload',
    destination: 'Forwarded safely',
    requestLine: 'POST https://api.example.com/v1/search  body={ "query": "Go 1.26 docs" }',
    headerLine: 'Watchman-Mediation: v=1, act="request", vd="allow", ph=:…:, ts=1798886400',
    checks: ['Public IP verified', 'No secrets detected', 'Header signed'],
    receiptStatus: 'receipt_v2 · allowed',
  },
];

export const ECOSYSTEM_TOOLS = [
  'Claude Code',
  'Cursor',
  'VS Code',
  'Windsurf',
  'MCP Servers',
  'Python Agents',
  'Linux',
  'macOS',
  'Windows',
  'Docker',
  'Kubernetes',
  'GitHub Actions',
  'OpenTelemetry',
] as const;

export const PROOF_STATS = [
  { value: '37 / 37', label: 'Offline attack vectors blocked' },
  { value: '0 / 13', label: 'False positives on benign fixtures' },
  { value: '14 µs', label: 'Median scanner latency (p50)' },
  { value: '27 / 27', label: 'Egress paths explicitly mapped' },
] as const;

export const INSTALL_COMMANDS = [
  {
    id: 'wrap',
    label: 'Wrap Claude',
    cmd: 'watchman wrap --landlock --seccomp --workspace . -- claude',
  },
  {
    id: 'go',
    label: 'Go install',
    cmd: 'go install github.com/Sourojitbanerjee/WatchmanAI/cmd/watchman@v0.2.0',
  },
  {
    id: 'binary',
    label: 'Binary',
    cmd: 'curl -sSfL https://github.com/Sourojitbanerjee/WatchmanAI/releases/download/v0.2.0/watchman_0.2.0_darwin_arm64.tar.gz | tar -xz',
  },
  {
    id: 'docker',
    label: 'Docker',
    cmd: 'docker build -t watchman:0.2.0 . && docker run --rm -p 127.0.0.1:8888:8888 watchman:0.2.0',
  },
] as const;

export const DOC_LINKS = [
  {
    label: 'v0.2.0 Release & Checksums',
    desc: 'Cross-platform archives, SHA-256 checksums, and CycloneDX SBOMs.',
    href: RELEASE_URL,
  },
  {
    label: 'Installation Guide',
    desc: 'Go 1.26+, release binaries, Docker, and Kubernetes Helm chart.',
    href: `${DOCS_BASE}/docs/installation.md`,
  },
  {
    label: 'Cryptography Architecture',
    desc: 'ML-KEM HPKE, Ed25519 + SLH-DSA-SHAKE-128f, and Merkle proofs.',
    href: `${DOCS_BASE}/docs/cryptography.md`,
  },
  {
    label: 'Security Model & Boundaries',
    desc: 'Safety floor invariants, R-01/R-02 defaults, and threat model.',
    href: `${DOCS_BASE}/docs/security-model.md`,
  },
  {
    label: 'MCP Integration Guide',
    desc: 'Stdio, HTTP/SSE, WebSocket, and control-file integrity manifests.',
    href: `${DOCS_BASE}/docs/mcp-integration.md`,
  },
] as const;

export const FAQ_ITEMS = [
  {
    id: 'what-is-watchman',
    question: 'What is WatchmanAI in plain English?',
    answer:
      'WatchmanAI is a free security firewall for AI agents. You run it between your AI coding assistant or automation script and the internet so it can inspect requests, block leaked API keys or dangerous actions, and record signed proof of what happened.',
  },
  {
    id: 'supported-agents',
    question: 'Does it work with Claude Code, Cursor, and MCP servers?',
    answer:
      'Yes. You can launch CLI tools directly with watchman wrap -- claude, route Cursor, VS Code, Windsurf, or Python agents through the local HTTP/WebSocket proxy, and inspect MCP tool calls over stdio, HTTP/SSE, and WebSocket.',
  },
  {
    id: 'is-it-free',
    question: 'Is WatchmanAI really free and open source?',
    answer:
      'Yes. Every feature—including post-quantum signing, Merkle audit logs, Landlock/seccomp sandboxing, and the read-only evidence viewer—ships under the permissive Apache-2.0 license with no paid enterprise paywall or ELv2 restrictions.',
  },
  {
    id: 'how-it-stops-leaks',
    question: 'How does WatchmanAI stop API key leaks and prompt injections?',
    answer:
      'Before any request leaves your machine or reaches a tool, WatchmanAI decodes obfuscated text (like base64, hex, or hidden Unicode), unpacks nested zip/gzip/tar archives, and scans for API keys, canary tokens, cloud metadata SSRF attacks, and prompt-injection patterns.',
  },
  {
    id: 'why-post-quantum',
    question: 'Why does WatchmanAI include post-quantum cryptography?',
    answer:
      'Security logs are often stored for years. WatchmanAI combines classical cryptography (X25519 and Ed25519) with post-quantum algorithms (ML-KEM HPKE and pure-Go SLH-DSA-SHAKE-128f) so audit receipts stay protected even against future quantum computers.',
  },
  {
    id: 'can-agent-bypass',
    question: 'Can an AI agent bypass the firewall on its own?',
    answer:
      'By default, subprocesses inherit your host network unless you turn on OS isolation. To stop direct socket bypasses, enable sandbox.network_mode: deny, run watchman wrap with --landlock --seccomp on Linux (or Seatbelt on macOS), or pair it with a host firewall or Kubernetes NetworkPolicy.',
  },
] as const;

export const EXCEPTION_PATHS = [
  { id: 'proxy.connect.opaque', status: 'PARTIAL', note: 'Host/SNI/pinning enforced; encrypted bytes unread unless TLS MITM is enabled.' },
  { id: 'dns.resolution', status: 'PARTIAL', note: 'Resolved A/AAAA checked for SSRF; OS resolver unencrypted.' },
  { id: 'cli.admin_client.http', status: 'PARTIAL', note: 'Pinned dialer & TLS 1.2+; omits flight-recorder receipt.' },
  { id: 'process.raw_tcp.direct', status: 'UNPROTECTED', note: 'Bypasses proxy under default inherit; enable network_mode: deny or OS firewall.' },
  { id: 'process.raw_udp.direct', status: 'UNPROTECTED', note: 'Direct UDP/QUIC skips proxy mediation unless isolated.' },
  { id: 'process.unix_socket.direct', status: 'UNPROTECTED', note: 'Unix domain socket mediation is not implemented.' },
  { id: 'dns.encrypted_transport', status: 'UNSUPPORTED', note: 'No built-in DoH/DoT client; delegates to OS resolver.' },
  { id: 'http2.cleartext', status: 'UNSUPPORTED', note: 'No h2c listener or upstream; plaintext uses HTTP/1.1.' },
  { id: 'http3.quic', status: 'UNSUPPORTED', note: 'No QUIC listener or relay.' },
] as const;
