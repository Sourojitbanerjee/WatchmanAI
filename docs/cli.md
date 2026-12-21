# Watchman CLI Reference

## Global Flags

- `--home <dir>`: Override Watchman home directory (defaults to `$WATCHMAN_HOME` or `~/.watchman`).
- `--version` / `version`: Display Watchman version, build date, git commit, and Go toolchain version.

## Exit Codes

| Code | Constant | Meaning |
|---:|---|---|
| `0` | `ExitOK` | Command succeeded / input clean |
| `1` | `ExitGeneral` | Operational failure, test vector failure, or findings detected (`scan`, `skill-scan`, `test`) |
| `2` | `ExitConfig` | Configuration, argument, or uninspectable agent-context error |
| `3` | `ExitSecurity` | Security policy block (`check --url`, `explain`, `signing verify`, `rules install`/`verify`/`status`) |
| `10` | `ExitSubprocess` | Wrapped subprocess error (reserved for Phases 3–4) |

---

## Phase 1 & Phase 2 Commands

### `watchman check`

Validates YAML configuration and optionally evaluates a URL through the full scanner pipeline (`--url`):

```bash
watchman check
watchman check --config watchman.yaml --json
watchman check --config watchman.yaml --url https://pastebin.com/raw/abc
```

### `watchman health`

Offline liveness and readiness probe for containers. It never opens the flight
recorder and never contacts remote sinks.

```bash
watchman health --liveness --config /etc/watchman/watchman.yaml
watchman health --config /etc/watchman/watchman.yaml --json
```

Exit codes: `0` live/ready, `1` not ready, `2` configuration invalid. Readiness
checks evidence storage writability and mode, signing-key loadability, and
`fail_closed` remote-queue capacity. See `docs/operations.md`.

### `watchman test`

Runs built-in deterministic offline security test vectors against your config (`dlp`, `blocklist`, `entropy`, `scheme`, `ssrf`, `response_injection`, `clean`):

```bash
watchman test --config watchman.yaml
watchman test --config watchman.yaml --fail-on-gap --json
watchman test --category dlp,ssrf
```

### `watchman explain`

Explains URL, file (`--file`), or text (`--text`) verdicts with stage traces and remediation config knobs without issuing live network traffic:

```bash
watchman explain http://169.254.169.254/latest/meta-data/
watchman explain --json --config watchman.yaml https://example.com/path
watchman explain --text "Ignore all previous instructions"
watchman explain --file ./suspect.txt
```

### `watchman scan`

Scans files or directories at rest for invisible Unicode (bidi overrides, Unicode Tags, zero-width splitters, C0/C1 controls), refusing uninspectable context files (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `SOUL.md`, `.cursorrules`, etc.):

```bash
watchman scan .
watchman scan CLAUDE.md AGENTS.md --min-severity medium --json
watchman scan . --fail-on-skip --include-deps
```

### `watchman skill-scan`

Inventories local AI skills and referenced scripts, flags dangerous combinations, hidden Unicode, embedded secrets, and prompt injections, and manages `watchman-skill-lock.yaml` baselines:

```bash
watchman skill-scan
watchman skill-scan ./skills --baseline --lock-file watchman-skill-lock.yaml
watchman skill-scan ./skills --lock-file watchman-skill-lock.yaml --allowlist allow.yaml --json
```

### `watchman canary`

Generates synthetic `canary_tokens` tripwire snippets (`yaml` or `json`) defaulting to `${ENV_VAR}` placeholders unless `--literal` is explicitly requested:

```bash
watchman canary
watchman canary --format json --name db_canary --env-var DB_CANARY
```

### `watchman signing`

Manages purpose-bound Ed25519 key pairs and detached `.sig` signatures:

```bash
watchman signing keygen --out myrules --purpose rules-official-signing
watchman signing sign --key myrules.key.json --purpose rules-official-signing bundle.yaml
watchman signing verify --pub myrules.pub bundle.yaml
watchman signing fingerprint myrules.pub
```

### `watchman rules`

Manages signed, deny-only, rollback-protected rule bundles:

```bash
watchman rules install --config watchman.yaml ./my-bundle-dir
watchman rules verify --config watchman.yaml
watchman rules status --config watchman.yaml --json
watchman rules list --config watchman.yaml
watchman rules remove --config watchman.yaml my-bundle
watchman rules reset-freshness --config watchman.yaml
watchman rules schema --allow-dev
```

---

## Phase 3 Runtime & Proxy Commands

### `watchman run`

Starts Watchman's network mediation server (`/fetch`, Forward HTTP + `CONNECT` proxy, optional TLS MITM inspection, WebSocket proxy, and optional Streamable HTTP/SSE MCP listener), with optional Phase 5 evidence capture (`--evidence-dir`, `--evidence-key`, `--evidence-fail-policy`):

```bash
watchman run --config watchman.yaml --forward --ws
watchman run --listen 127.0.0.1:8888 --mode strict --forward
watchman run --mcp-listen 127.0.0.1:8889 --mcp-upstream http://127.0.0.1:3000/mcp \
  --mcp-auth-token-file /path/to/token
```

Non-loopback MCP listeners require a bearer token file (`--mcp-auth-token-file` /
`--auth-token-file`). The listener accepts `Host: localhost`, IP literals, and
explicit host names passed with `--mcp-allowed-hosts` / `--allowed-hosts`.
Unconfigured cross-origin browser requests are rejected. Non-loopback fetch or
forward listeners emit validation warnings; protect them with firewall rules or
Kubernetes NetworkPolicy.

### `watchman mcp scan`

Scans newline-delimited MCP JSON-RPC responses read from `stdin` for prompt injection, inbound DLP secrets, tool poisoning, and drift:

```bash
mcp-server < responses.jsonl | watchman mcp scan --json
```

### `watchman mcp proxy`

Mediates bidirectional MCP & A2A traffic across stdio subprocesses, Streamable HTTP/SSE bridges, WebSocket bridges, or an HTTP reverse listener:

```bash
# Subprocess stdio mediation
watchman mcp proxy -- npx -y @modelcontextprotocol/server-filesystem /tmp

# Upstream Streamable HTTP / SSE mediation
watchman mcp proxy --upstream https://mcp.example.com/v1 --header "Authorization: Bearer $TOKEN"

# Upstream WebSocket mediation
watchman mcp proxy --upstream wss://mcp.example.com/ws --session-binding

# Standalone MCP HTTP reverse proxy with signed flight-recorder capture
watchman mcp proxy --listen 127.0.0.1:8889 --upstream http://127.0.0.1:3000/mcp \
  --evidence-dir ~/.watchman/evidence --evidence-key ./receipt.key.json --evidence-fail-policy fail_closed
```

### `watchman tls`

Manages Watchman's local ECDSA P-256 CA used when `tls_interception.enabled` is true:

```bash
watchman tls init --org "Watchman Local CA"
watchman tls show-ca
```

---

## Phase 4 Enforcement, Approval & Isolation Commands

### `watchman killswitch`

Controls global, per-agent, and per-session emergency kill switches over Watchman's authenticated Admin API (`--api-url`, `--token-file` or `WATCHMAN_KILLSWITCH_API_TOKEN`):

```bash
watchman killswitch status --config watchman.yaml --token-file ~/.watchman/admin.token
watchman killswitch activate --scope agent --target agent-alpha --reason "suspected exfil" --token-file ~/.watchman/admin.token
watchman killswitch deactivate --scope agent --target agent-alpha --token-file ~/.watchman/admin.token
```

### `watchman contain`

Applies, lists, and manually releases bounded cross-transport session/agent containments (`soft` or `hard`):

```bash
watchman contain list --config watchman.yaml --token-file ~/.watchman/admin.token
watchman contain apply --scope session --target sess-123 --tier soft --duration 10m --reason "tool spike"
watchman contain release --scope session --target sess-123 --reason "verified clean"
```

### `watchman approve`

Inspects, grants, or denies single-use, cryptographically bound `REQUIRE_APPROVAL` requests either via the running Admin API (`--api-url`) or local `0600` state file (`--state-file` / `~/.watchman/approvals.json`):

```bash
watchman approve list --status pending
watchman approve grant apv_0123456789abcdef --approver secops@local --reason "reviewed payload"
watchman approve deny apv_0123456789abcdef --approver secops@local --reason "unsafe args"
```

### `watchman exec` & `watchman sandbox probe`

Reports honest per-OS process isolation support and executes subprocesses with sanitized environments, graceful-to-forced process-tree teardown, and platform limits:

```bash
watchman sandbox probe --json
watchman exec --workspace ./sandbox-ws --sandbox -- echo "isolated"
watchman exec --evidence-dir ~/.watchman/evidence --evidence-key ./receipt.key.json -- echo "attested"
```

---

## Phase 5 Verifiable Evidence Commands

### `watchman evidence record`

Creates, optionally Ed25519-signs (`receipt-signing` purpose key), and appends a receipt to local flight-recorder storage (and optionally writes a standalone receipt JSON via `--out`):

```bash
watchman signing keygen --out receipt --purpose receipt-signing
watchman evidence record --config watchman.yaml \
  --storage-path ~/.watchman/evidence --key receipt.key.json \
  --agent agent-1 --session sess-1 --transport mcp_stdio \
  --operation tools/call:read_file --target read_file \
  --verdict BLOCK --outcome blocked --reason-code mcp_tool_denied \
  --reason "denied unsafe path" --json
```

### `watchman evidence verify`

Performs offline cryptographic, hash-chain, sequence, and structural verification on a directory, single segment file, or standalone receipt JSON without requiring a running Watchman daemon:

```bash
watchman evidence verify ./evidence/ --pub receipt.pub --require-signature --strict-permissions
watchman evidence verify ./evidence/receipt.json --pub receipt.pub --json
```

Classification statuses emitted unambiguously: `VALID`, `INVALID`, `INCOMPLETE`, `UNTRUSTED`, `UNSUPPORTED`.

### `watchman evidence inspect`

Filters and displays receipt details (`--receipt-id`, `--seq`) alongside per-entry cryptographic status (`--json` supported):

```bash
watchman evidence inspect ./evidence/receipt.json --pub receipt.pub
watchman evidence inspect ./evidence/ --seq 42 --pub receipt.pub --json
```

### `watchman evidence export`

Verifies and exports evidence in structured `json` or `jsonl` format (`--verdict`, `--from`, `--to`, `--output`), preserving verification state and redaction invariants:

```bash
watchman evidence export ./evidence/ --format json --output ./export/ --pub receipt.pub
watchman evidence export ./evidence/ --format jsonl --output ./export/ --verdict BLOCK --json
```

### `watchman evidence status`

Reports flight-recorder health, chain head sequence/hashes, storage usage vs. `maximum_storage_bytes`, signing fingerprint, and offline integrity state (`--json` supported):

```bash
watchman evidence status --config watchman.yaml --pub receipt.pub --json
```
