# Troubleshooting

This page lists common problems and the checks that usually find the cause.

## First checks

Validate the configuration:

```bash
./watchman check --config watchman.yaml
```

Check health while Watchman runs:

```bash
./watchman health --config watchman.yaml --json
```

Check the logs. The balanced preset writes JSON logs to standard output or the
configured log output.

## Build and start problems

| Symptom | Likely cause | Action |
|---|---|---|
| `go: go.mod requires go >= 1.26` | Older Go toolchain and `GOTOOLCHAIN=local` | Install Go 1.26 or later. |
| Build fails on `gobwas/ws` | Offline build with an old local toolchain | Use Go 1.26 or later. |
| `config ... writable by group or other` | Config file mode is `0664` or `0666` | Run `chmod 0644 watchman.yaml`. |
| Unknown YAML field error | Typo, wrong indentation, or unsupported option | Compare with `docs/configuration.md` and run `watchman check`. |
| `watchman check` fails on `ssrf.ip_allowlist` | CIDR is invalid, has host bits, is `/0`, or overlaps an immutable metadata range | Use a valid network CIDR that does not cover metadata addresses. |
| `watchman check` says `mode: audit` with `enforce: true` | `enforce` defaults to `true` when omitted | Set `enforce: false` for an audit posture, or change the mode. |

## Runtime and proxy problems

| Symptom | Likely cause | Action |
|---|---|---|
| `watchman run` warns about a non-loopback listener | The listen address is not loopback | Protect the port with firewall rules or a Kubernetes NetworkPolicy, or bind to `127.0.0.1`. |
| MCP listener refuses a request with HTTP `401` | Non-loopback listener has no bearer token | Set `--mcp-auth-token-file` or bind to loopback. |
| MCP listener returns `Host` or `Origin` error | The client uses an unlisted Host or Origin | Add it with `--mcp-allowed-hosts` or `--mcp-allowed-origins`. |
| `/fetch` returns `403` with `ssrf_metadata` | The URL targets a cloud metadata address | Do not fetch metadata. The safety floor blocks it. |
| `/fetch` or forward proxy returns `403` with `dlp_match` | A secret appears in the request | Remove the secret or use a safe placeholder. |
| Local fixture is blocked by SSRF | Loopback and private IPs are blocked by default | For local tests only, allow loopback. Do not use this in production. |
| `watchman test --config examples/demo/watchman.yaml` fails one SSRF vector | The demo config allows loopback SSRF on purpose | Use a generated balanced config for `watchman test`. |

## MCP problems

| Symptom | Likely cause | Action |
|---|---|---|
| Tool call returns `403` with `tool_policy_deny` | An `mcp_tool_policy` rule matches the tool | Review the rule and the audit log. |
| Tool response returns `403` with `prompt_injection` | A response pattern matched | Review the upstream content. Change `response_scanning` only after you understand the risk. |
| Tool call returns `403` with `dlp_match` | A secret appears in an argument | Remove the secret or adjust DLP patterns. |
| Tool call returns `403` with `approval_required` | A rule uses `action: ask` and approvals are enabled | Approve the request. See [Integration Examples](integration-examples.md). |
| Retry after approval returns `403` with `approval_replay` | An approval is single-use | Request a new approval. |
| New tool is withheld | `mcp_tool_scanning.new_tool_admission` is `withhold` or drift is detected | Review the tool list and update the baseline. |
| `baseline status` reports `seeded: false` | No baseline was approved, or `persist_baseline` is false | Enable `persist_baseline` and run `mcp baseline approve`. |

## Admin and approval problems

| Symptom | Likely cause | Action |
|---|---|---|
| Admin API returns `401` | Token file is missing, empty, symlinked, or group-readable | Use a regular file with mode `0600` and a non-empty token. |
| Admin command cannot connect | Admin API is not running, or the URL is wrong | Set `kill_switch.listen` and pass `--api-url`. With `--config`, the CLI uses the configured address. |
| Kill switch blocks everything | `kill_switch.enabled: true` at startup, or an operator activated it | Check `killswitch status`. Run `killswitch deactivate`. |
| All calls return `403` with `kill_switch` | Global kill switch is active | Deactivate the switch after you confirm the cause. |
| Calls return `403` with `session_contained` | The session or agent is contained | Run `contain list`, then `contain release`. |

## Evidence problems

| Symptom | Likely cause | Action |
|---|---|---|
| `watchman health` says not ready: evidence storage | Directory is missing, wrong owner, or mode is not `0700` | Set ownership for uid `65532` and mode `0700` in containers, or use the current user for local runs. |
| `watchman health` says not ready: signing key | Key is missing, wrong purpose, or insecure permissions | Create it with `watchman signing keygen --purpose receipt-signing --out receipt`. |
| `evidence verify` reports `INCOMPLETE` | No complete entries exist, or the recorder is still writing | Stop Watchman after recording, then verify again. |
| `evidence verify` reports `UNTRUSTED` | The public key does not match the signing key | Use the matching `.pub` file with `--pub`. |
| `evidence verify` reports `INVALID` | Evidence was changed, truncated, or re-ordered | Restore from backup. Do not edit evidence by hand. |
| `evidence verify` reports `empty_evidence` | The directory has no evidence segments | Run a protected operation first, and check `evidence.storage_path`. |
| `rules verify` fails with `no such file or directory` | No rule bundle directory or installed bundle exists | Install a bundle, or pass `--rules-dir`. The default setup uses built-in rules. |

## Docker and Kubernetes problems

| Symptom | Likely cause | Action |
|---|---|---|
| Container exits: `unsafe evidence path or permissions` | Volume is owned by root or has mode `0755` | Run `chown -R 65532:65532` and `chmod 0700` on the volume. |
| Container cannot read a token file | Host file is not readable by uid `65532` | Fix host ownership or file mode. |
| Metrics scrape returns `401` | Bearer token is missing or wrong | Send `Authorization: Bearer <metrics_token>`. |
| Metrics endpoint refuses a non-loopback bind | `metrics_allow_remote` is false | Set `metrics_allow_remote: true` and a token file, or bind to loopback. |
| Kubernetes Secret creation fails | Namespace does not exist | Run `kubectl apply -f deploy/kubernetes/namespace.yaml` first. |
| Kubernetes ConfigMap config fails `watchman check` | Placeholder URL or wrong secret path | Edit `deploy/kubernetes/configmap.yaml`, then validate again. |
| Remote queue grows | Sink is down or egress is blocked | Check `watchman evidence delivery-status` and the NetworkPolicy. |

## Getting more detail

Use `--json` on `check`, `health`, `explain`, `evidence status`,
`evidence verify`, `telemetry status`, and `mcp scan` for machine-readable
output.

For block reason meanings, see
[Common Failure Explanations](common-failure-explanations.md). For deployment
details, see [Operations](operations.md).
