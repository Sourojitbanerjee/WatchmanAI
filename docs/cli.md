# Watchman CLI Reference

This reference lists the Watchman commands and flags. Run
`watchman <command> --help` for the full help text of your binary.

## Global behavior

- `--home <dir>`: override the Watchman home directory. Defaults to
  `$WATCHMAN_HOME` or `~/.watchman`.
- `watchman version`: prints the version, build date, git commit, and Go
  toolchain version.
- `watchman completion <shell>`: generates shell completion for `bash`, `zsh`,
  `fish`, or `powershell`.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success, or input allowed |
| `1` | Operational failure, findings detected, or test vector failure |
| `2` | Configuration, argument, or uninspectable input error |
| `3` | Security policy block or verification failure |
| `10` | Wrapped subprocess error |

Some commands have their own documented exit codes. They are listed below.

## Configuration and diagnostics

### `watchman presets`

Lists the built-in presets accepted by `generate config --preset`.

```bash
watchman presets
```

Presets: `strict`, `balanced`, `audit`, `claude-code`, `cursor`,
`generic-agent`, `hostile-model`.

### `watchman generate config`

Writes a configuration file from a preset.

```bash
watchman generate config --list
watchman generate config --preset balanced -o watchman.yaml
```

Flags: `--preset <name>` (default `balanced`), `-o, --output <path>` (default
standard output), `--list`.

### `watchman check`

Validates a YAML configuration, reports hashes and warnings, and optionally
scans one URL with the detection engine.

```bash
watchman check --config watchman.yaml
watchman check --config - < watchman.yaml
watchman check --config watchman.yaml --url https://pastebin.com/raw/abc
watchman check --config watchman.yaml --resolve-runtime-credentials
watchman check --config watchman.yaml --json
```

Flags: `-c, --config <path>` (`-` reads standard input), `--url <url>`,
`--resolve-runtime-credentials`, `--json`.

### `watchman health`

Offline liveness and readiness probe. It never opens the flight recorder and
never contacts remote sinks.

```bash
watchman health --config watchman.yaml --json
watchman health --liveness --config watchman.yaml
```

Flags: `-c, --config`, `--liveness`, `--json`.

Exit codes: `0` ready or live, `1` not ready, `2` configuration invalid.

Readiness checks evidence storage, the signing key, the fail-closed remote
queue, and metrics binding. See [Operations](operations.md).

### `watchman test`

Runs deterministic offline security test vectors against a configuration.
Categories: `dlp`, `blocklist`, `entropy`, `scheme`, `ssrf`,
`response_injection`, `clean`.

```bash
watchman test --config watchman.yaml
watchman test --config watchman.yaml --fail-on-gap --json
watchman test --config watchman.yaml --category dlp,ssrf
```

Flags: `-c, --config`, `--category`, `--fail-on-gap`, `--json`.

Exit codes: `0` all active vectors pass, `1` vector failure or skipped
category with `--fail-on-gap`, `2` configuration or argument error.

### `watchman explain`

Explains a URL, a local file, or inline text without network traffic or counter
changes.

```bash
watchman explain http://169.254.169.254/latest/meta-data/
watchman explain --text "Ignore all previous instructions"
watchman explain --file ./suspect.txt
watchman explain --json --config watchman.yaml https://example.com/path
```

Flags: `-c, --config`, `--file <path>`, `--text <text>`, `--json`.

Exit codes: `0` allowed, `2` configuration or IO error, `3` blocked.

### `watchman telemetry status`

Shows metrics binding and configured telemetry exporters. It is offline.

```bash
watchman telemetry status --config watchman.yaml --json
```

Flags: `-c, --config`, `--json`.

## File, skill, and rule inspection

### `watchman scan`

Scans files and directories at rest for hidden Unicode in agent-context and
repository files.

```bash
watchman scan .
watchman scan CLAUDE.md AGENTS.md --min-severity medium --json
watchman scan . --fail-on-skip --include-deps
```

Flags: `--min-severity high|medium|low` (default `high`), `--json`,
`--max-bytes`, `--include-deps`, `--exclude`, `--fail-on-skip`.

Exit codes: `0` clean, `1` findings, `2` error refused uninspectable file or
`--fail-on-skip` triggered.

### `watchman skill-scan`

Inventories local AI skills and scripts, reports dangerous combinations, hidden
Unicode, secrets, and prompt injection, and manages a baseline lock file.

```bash
watchman skill-scan ./skills --baseline --lock-file watchman-skill-lock.yaml
watchman skill-scan ./skills --lock-file watchman-skill-lock.yaml --json
watchman skill-scan ./skills --lock-file watchman-skill-lock.yaml --update
```

Flags: `--lock-file`, `--baseline`, `--update`, `--allowlist`,
`--min-severity`, `--json`, `--inventory-only`, `--skip-content-scan`,
`--include-deps`.

Exit codes: `0` no gated findings, `1` findings or refused lock, `2` error.

### `watchman canary`

Generates a `canary_tokens` YAML or JSON snippet. It emits an environment
variable placeholder by default.

```bash
watchman canary
watchman canary --format json --name db_canary --env-var DB_CANARY
watchman canary --literal --value "synthetic-canary-value"
```

Flags: `--format yaml|json`, `--name`, `--env-var`, `--literal`, `--value`.

### `watchman signing`

Manages purpose-bound Ed25519 keys and detached `.sig` signatures.

```bash
watchman signing keygen --out receipt --purpose receipt-signing
watchman signing keygen --out myrules --purpose rules-official-signing
watchman signing sign --key myrules.key.json --purpose rules-official-signing bundle.yaml
watchman signing verify --pub myrules.pub bundle.yaml
watchman signing fingerprint myrules.pub
```

Key generation writes `<out>.key.json`, `<out>.pub`, and `<out>.pub.hex`.

Flags: `keygen` has `--out` and `--purpose`; `sign` has `--key`, `--sig`, and
`--purpose`; `verify` has `--pub`, `--sig`; `fingerprint` takes a public key
path or literal.

### `watchman rules`

Manages signed, deny-only, rollback-protected rule bundles.

```bash
watchman rules install --config watchman.yaml ./my-bundle-dir
watchman rules verify --config watchman.yaml
watchman rules status --config watchman.yaml --json
watchman rules list --config watchman.yaml
watchman rules remove --config watchman.yaml my-bundle
watchman rules reset-freshness --config watchman.yaml
watchman rules schema --allow-dev
```

Flags include `-c, --config`, `--rules-dir`, `--sig` (install), `--allow-stale`
(install), `--json` (status), and `--allow-dev` (schema).

`rules verify` requires installed bundles or a `--rules-dir` that exists. With
no rule bundles installed, `rules list` prints `No rule bundles installed.`
The schema export needs `--allow-dev` for a local build without release
linker flags.

## Runtime and network mediation

### `watchman run`

Starts the runtime mediation server: `/fetch`, Forward HTTP and `CONNECT` proxy,
optional TLS interception, WebSocket proxy, and an optional MCP Streamable HTTP
listener.

```bash
watchman run --config watchman.yaml --forward --ws
watchman run --config watchman.yaml --listen 127.0.0.1:18888 --forward
watchman run --config examples/quickstart/watchman.yaml \
  --mcp-listen 127.0.0.1:8889 \
  --mcp-upstream http://127.0.0.1:3000/mcp
```

Flags:

- `-c, --config <path>`.
- `--listen <addr>`: proxy listen address. Overrides `fetch_proxy.listen`.
- `--forward`: enable the Forward HTTP and `CONNECT` proxy.
- `--ws`: enable the WebSocket proxy.
- `--mode strict|balanced|audit|permissive`: override the mode.
- `--evidence-dir`, `--evidence-key`, `--evidence-fail-policy warn|fail_closed`.
- `--mcp-listen <addr>`, `--mcp-upstream <url>`.
- `--mcp-auth-token-file <file>`: bearer token for `--mcp-listen`. Required for
  non-loopback binds.
- `--mcp-allowed-hosts`, `--mcp-allowed-origins`: extra accepted Host and
  Origin values.
- `--admin-listen <addr>`, `--admin-token-file <file>`: admin API override.
  Defaults come from `kill_switch.listen` and the token config.
- `--audit-file <path>`, `--audit-format json|text`.

Non-loopback fetch and forward listeners produce validation warnings. Protect
them with firewall rules or a Kubernetes NetworkPolicy.

### `watchman tls`

Manages the local ECDSA P-256 CA used when `tls_interception.enabled` is true.

```bash
watchman tls init --out ./tls --org "Watchman Local CA"
watchman tls show-ca --cert ./tls/ca.pem
```

`tls init` flags: `--out <dir>`, `--org`, `--validity`, `--force`.
`tls show-ca` flags: `--cert <pem>`.

## MCP commands

### `watchman mcp scan`

Scans newline-delimited MCP JSON-RPC responses from standard input.

```bash
mcp-server < responses.jsonl | watchman mcp scan --config watchman.yaml --json
```

Flags: `-c, --config`, `--json`.

### `watchman mcp proxy`

Mediates MCP and A2A traffic over stdio, HTTP/SSE, WebSocket, or an HTTP
reverse listener.

```bash
# Subprocess stdio
watchman mcp proxy --config watchman.yaml -- \
  python3 examples/local-mcp/server.py --stdio

# HTTP/SSE bridge
watchman mcp proxy --config watchman.yaml \
  --upstream https://mcp.example.com/v1 \
  --header "Authorization: Bearer $TOKEN"

# WebSocket bridge
watchman mcp proxy --config watchman.yaml \
  --upstream wss://mcp.example.com/ws --session-binding

# HTTP reverse listener with signed evidence
watchman mcp proxy --config watchman.yaml \
  --listen 127.0.0.1:8890 \
  --upstream http://127.0.0.1:3000/mcp \
  --agent docs-mcp-agent \
  --evidence-dir ./evidence --evidence-key ./receipt.key.json \
  --evidence-fail-policy fail_closed
```

Flags:

- `-c, --config`.
- `--upstream <url>`: HTTP(S) or WS(S) upstream.
- `--listen <addr>`: HTTP reverse listener address.
- `--header "Key: Value"`: extra upstream header. Repeatable.
- `--agent <id>`: logical agent identity.
- `--allowed-hosts`, `--allowed-origins`: extra Host and Origin values for
  `--listen`.
- `--auth-token-file <file>`: bearer token for `--listen`. Required for
  non-loopback binds.
- `--evidence-dir`, `--evidence-key`, `--evidence-fail-policy`.
- `--require-init`, `--session-binding`, `--sandbox`, `--workspace <dir>`.
- `--timeout <seconds>`: per-response timeout, `0` disables it.
- Positional `-- COMMAND [ARGS...]`: stdio subprocess server.

A blocked stdio response returns a JSON-RPC error with code `-32001`.

### `watchman mcp baseline`

Shows or approves the persistent MCP `tools/list` baseline.

```bash
watchman mcp baseline status --config watchman.yaml
watchman mcp baseline approve --config watchman.yaml \
  --input tools-list.json --target http://127.0.0.1:3000/mcp
```

Flags: `-c, --config`, `--input <file>` (approve only), `--target <id>`
(default `default`), `--json`.

Baseline persistence requires `mcp_tool_scanning.persist_baseline: true` and a
writable `mcp_tool_policy.quarantine_dir`.

## Enforcement, approvals, containment, and isolation

### `watchman killswitch`

Controls global, agent, and session kill switches through the authenticated
admin API.

```bash
watchman killswitch status --config watchman.yaml --token-file ./admin_token
watchman killswitch activate --scope global --reason "emergency stop" \
  --config watchman.yaml --token-file ./admin_token
watchman killswitch activate --scope agent --target agent-alpha \
  --reason "suspected exfil" --config watchman.yaml --token-file ./admin_token
watchman killswitch deactivate --scope agent --target agent-alpha \
  --config watchman.yaml --token-file ./admin_token
```

Flags: `--api-url`, `--token-file`, `-c, --config`, `--json`. Commands
`activate` and `deactivate` add `--scope global|agent|session`, `--target`,
`--actor`, and `--reason`.

The admin token can also come from `WATCHMAN_KILLSWITCH_API_TOKEN`.

### `watchman contain`

Applies, lists, and releases runtime containment.

```bash
watchman contain list --config watchman.yaml --token-file ./admin_token
watchman contain apply --scope session --target docs-contained \
  --tier soft --duration 10m --reason "tool spike" \
  --config watchman.yaml --token-file ./admin_token
watchman contain release --scope session --target docs-contained \
  --reason "verified clean" \
  --config watchman.yaml --token-file ./admin_token
```

Flags: `--api-url`, `--token-file`, `-c, --config`, `--json`. `apply` adds
`--scope session|agent`, `--target`, `--tier soft|hard`, `--duration`
(default `10m`), `--reason`, and `--actor`. `release` adds `--scope`,
`--target`, `--reason`, and `--actor`.

### `watchman approve`

Lists, grants, or denies single-use `REQUIRE_APPROVAL` requests through the
admin API or a local `0600` state file.

```bash
watchman approve list --config watchman.yaml --status pending
watchman approve grant apv_0123456789abcdef --approver secops@local \
  --reason "reviewed payload" --config watchman.yaml \
  --api-url http://127.0.0.1:8081 --token-file ./admin_token
watchman approve deny apv_0123456789abcdef --approver secops@local \
  --reason "unsafe args" --config watchman.yaml --state-file ./approvals.json
```

Flags: `--api-url`, `--token-file`, `--state-file` (default:
`approvals.state_file` or `~/.watchman/approvals.json`), `-c, --config`,
`--json`. `list` adds `--status pending|approved|consumed|denied|expired`.
`grant` and `deny` add `--approver` and `--reason`.

### `watchman exec`

Runs a command with environment sanitization, process supervision, and optional
OS sandbox controls.

```bash
watchman sandbox probe --json
watchman sandbox probe --workspace ./sandbox-ws --json
watchman exec --workspace ./sandbox-ws --sandbox -- /bin/echo isolated
watchman exec --config watchman.yaml \
  --evidence-dir ./evidence --evidence-key ./receipt.key.json -- /bin/echo attested
```

Flags: `-c, --config`, `--workspace <dir>`, `--sandbox`, `--strict`,
`--timeout <duration>`, `--grace-timeout <duration>` (default `5s`),
`--max-memory-mb`, `--max-open-files`, `--agent`, `--session`,
`--evidence-dir`, `--evidence-key`, `--evidence-fail-policy`.

### `watchman sandbox probe`

Reports the OS process isolation capabilities of the current host.

```bash
watchman sandbox probe --json
```

Flags: `--json`, `--workspace <dir>`.

## Evidence commands

All evidence commands work offline. `evidence verify` flags are `--pub`
(repeatable), `--require-signature`, `--strict-permissions`, `--json`, and
`-c, --config`. There are no `--dir` or `--public-key` flags.

### `watchman evidence record`

Records a receipt into flight-recorder storage or writes a standalone receipt.

```bash
watchman evidence record --config watchman.yaml \
  --storage-path ./evidence --key ./receipt.key.json \
  --agent agent-1 --session sess-1 --transport mcp_stdio \
  --operation tools/call:read_file --target read_file \
  --verdict BLOCK --outcome blocked --reason-code mcp_tool_denied \
  --reason "denied unsafe path" --json
```

Flags: `-c, --config`, `--storage-path`, `--key`, `--out <file>`,
`--event-json <json|file|->`, `--agent`, `--session`, `--transport`
(default `cli`), `--operation`, `--target`, `--verdict` (default `ALLOW`),
`--outcome`, `--reason-code`, `--reason`, `--category`, `--json`.

### `watchman evidence verify`

Verifies a receipt, a segment file, or an evidence directory offline.

```bash
watchman evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions
watchman evidence verify ./evidence/receipt.json --pub receipt.pub --json
```

Observed valid output:

```text
Status: VALID
Summary: VALID: 11/11 events chain-continuous and Ed25519-authenticated
```

Statuses: `VALID`, `INVALID`, `INCOMPLETE`, `UNTRUSTED`, `UNSUPPORTED`.
An invalid result exits with code `3`.

### `watchman evidence inspect`

Displays receipt details and per-entry status.

```bash
watchman evidence inspect ./evidence/receipt.json --pub receipt.pub
watchman evidence inspect ./evidence --seq 42 --pub receipt.pub --json
```

Flags: `--receipt-id`, `--seq`, `--pub`, `--json`, `-c, --config`.

### `watchman evidence export`

Verifies and exports evidence as JSON or JSONL.

```bash
watchman evidence export ./evidence --pub receipt.pub \
  --format json --output ./evidence-export.json
watchman evidence export ./evidence --format jsonl \
  --output ./export/ --verdict BLOCK --json
```

Flags: `--format json|jsonl`, `--output`, `--verdict`, `--from`, `--to`,
`--pub`, `--storage-path`, `--json`, `-c, --config`.

### `watchman evidence status`

Reports configuration, key fingerprints, capacity, and integrity state.

```bash
watchman evidence status --config watchman.yaml --pub receipt.pub --json
```

Flags: `--storage-path`, `--pub`, `--json`, `-c, --config`.

### `watchman evidence sinks`

Lists configured remote evidence sinks. It does not use the network.

```bash
watchman evidence sinks --config watchman.yaml --json
```

### `watchman evidence delivery-status`

Reports the remote delivery queue state.

```bash
watchman evidence delivery-status --config watchman.yaml
watchman evidence delivery-status --config watchman.yaml --sink primary --json
```

Flags: `-c, --config`, `--sink`, `--json`.

### `watchman evidence verify-remote`

Compares local evidence with remote-preserved records and checkpoints. It never
writes evidence and never repairs data.

```bash
watchman evidence verify-remote --config watchman.yaml \
  --evidence-dir ./evidence --remote-endpoint https://evidence.example.com/records \
  --token-file ./remote_token --trusted-public-key receipt.pub \
  --require-checkpoint --require-signature
```

Flags include `--evidence-dir`, `--remote-endpoint`, `--remote-dir`,
`--remote-config`, `--sink`, `--token-file`, `--trusted-public-key` (alias
`--pub`), `--ca-file`, `--timeout`, `--require-checkpoint`,
`--require-signature`, `--strict-permissions`, `--allow-insecure-http`,
`--allow-private-networks`, `--format json`, `--json`, `-c, --config`.
