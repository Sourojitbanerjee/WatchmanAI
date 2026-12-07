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

Starts Watchman's network mediation server (`/fetch`, Forward HTTP + `CONNECT` proxy, optional TLS MITM inspection, WebSocket proxy, and optional Streamable HTTP/SSE MCP listener):

```bash
watchman run --config watchman.yaml --forward --ws
watchman run --listen 127.0.0.1:8888 --mode strict --forward
watchman run --mcp-listen 127.0.0.1:8889 --mcp-upstream http://127.0.0.1:3000/mcp \
  --mcp-auth-token-file /path/to/token
```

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

# Standalone MCP HTTP reverse proxy
watchman mcp proxy --listen 127.0.0.1:8889 --upstream http://127.0.0.1:3000/mcp
```

### `watchman tls`

Manages Watchman's local ECDSA P-256 CA used when `tls_interception.enabled` is true:

```bash
watchman tls init --org "Watchman Local CA"
watchman tls show-ca
```
