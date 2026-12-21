# Watchman Configuration Guide

Watchman configuration is defined in a single YAML document (`version: 1`) loaded with strict field checking (`KnownFields(true)`). Unknown keys, misspelled options, trailing YAML documents (`---`), and non-finite floating-point literals (`NaN`, `Inf`) fail closed at load time.

## Generating a Config

```bash
watchman presets
watchman generate config --preset balanced -o watchman.yaml
```

Available presets:

| Preset | Mode | Enforce | Intended Use |
|---|---|---|---|
| `strict` | `strict` | `true` | Allowlist-only egress with blocking enforcement |
| `balanced` | `balanced` | `true` | General monitored browsing and API allowlist |
| `audit` | `audit` | `false` | Evaluation posture (logs ordinary findings) |
| `claude-code` | `balanced` | `true` | Coding-agent defaults with stricter MCP/response blocking |
| `cursor` | `balanced` | `true` | IDE coding-agent posture |
| `generic-agent` | `balanced` | `true` | General autonomous agent onboarding |
| `hostile-model` | `strict` | `true` | High-assurance posture for untrusted model behavior |

## Security-Boolean Defaults

Security-critical booleans (`enforce`, `dlp.enabled`, `dlp.scan_env`, `ssrf.fail_closed`, `ssrf.block_metadata`, `forward_proxy.sni_verification`, `flight_recorder.enabled`, `response_scanning.enabled`, `request_body_scanning.enabled`, `seed_phrase_detection.enabled`) default to **`true`** when omitted or YAML `null`. Only an explicit `false` disables them.

Note that `mode: audit` does **not** disable blocking automatically if `enforce` is omitted (`true`). `watchman check` emits an explicit warning when `mode: audit` is combined with `enforce: true`.

## Phase 2 Detection Policy Fields

- **`ssrf.ip_allowlist`**: CIDRs allowed inside internal ranges. Invalid CIDRs, `/0`, host bits set, and any CIDR overlapping immutable metadata ranges (`169.254.0.0/16`, `168.63.129.16/32`, `100.100.100.200/32`, `fd00:ec2::254/128`, `::ffff:169.254.0.0/112`) are rejected at validation time.
- **`dns.host_overrides`**: Static hostname-to-IP overrides for internal integration or deterministic tests (rejects empty names, IP literals, wildcards, and empty labels).
- **`fetch_proxy.monitoring`**: `max_data_per_minute`, `max_requests_per_minute`, `entropy_threshold`, `subdomain_entropy_threshold`, `query_entropy_exclusions`, `path_entropy_exclusions`, `blocklist`.
- **`dlp`**: `min_env_secret_length` (default `16`), `secrets_file`, `card_bare_action`, `github_enterprise_hosts`, `gitlab_hosts`, and custom `patterns` with `keywords`, `keyword_window`, `validator` (`luhn`, `mod97`, `aba`, `wif`, `dea`, `npi`, `bech32`, `base58check`, `eip55`, `solana`), and local-only `exempt_domains`.
- **`canary_tokens`**: Synthetic tripwire decoys (`tokens[].name`, `value`, `env_var`); token secret values are excluded (`json:"-"`) from status/diagnostic exports.
- **`response_scanning`**: Prompt-injection regexes, `include_defaults`, `max_scan_bytes`, `action` (`block`, `warn`, `strip`), and local `exempt_domains` (exempts only configurable non-core response patterns; immutable core prompt-injection rules still run).
- **`rules`**: `rules_dir`, `min_confidence`, `include_experimental`, `allow_degraded`, `trust_embedded_keys`, `allow_unversioned_bundle_load`, `disabled`, and `trusted_keys` (64-char lowercase hex Ed25519 keys with optional `tier` binding).

## Phase 3 Mediation & Proxy Configuration

- **`forward_proxy`**: `enabled`, `listen`, `max_tunnel_seconds`, `idle_timeout_seconds`, `sni_verification` (default `true`), `sni_require_tls`, `connect_ports` (allowlisted TCP ports for `CONNECT`).
- **`tls_interception`**: Optional local-CA MITM inspection (`enabled`, `ca_cert_path`, `ca_key_path`, `passthrough_domains`, `cert_ttl`, `cert_cache_size`, `max_response_bytes`).
- **`websocket_proxy`**: `enabled`, `max_message_bytes`, `max_concurrent_connections`, `scan_text_frames` (default `true`), `allow_binary_frames`, `forward_cookies`, `strip_compression` (default `true`), `origin_policy` (`rewrite` or `forward`).
- **`mcp_input_scanning` / `mcp_tool_scanning` / `mcp_tool_policy` / `mcp_session_binding` / `tool_chain_detection`**: Argument/response scanning, tool poisoning + rug-pull drift detection (`detect_drift`, `new_tool_admission`), deterministic tool/arg/shell-normalized policy rules, isolated per-session tool inventory binding, and multi-step attack chain detection. `mcp_input_scanning.enabled` and `mcp_tool_scanning.enabled` default to `true` when omitted; `mcp_tool_policy`, `mcp_session_binding` and `tool_chain_detection` stay opt-in and the MCP runtime warns when they are disabled.
- **`a2a_scanning` / `browser_shield` / `media_policy` / `request_policy`**: A2A Agent Card & message scanning, HTML/SVG hidden-trap stripping, JPEG/PNG metadata stripping + audio/video gating, and declarative HTTP route/GraphQL/discriminator policies.

## Phase 4 Enforcement, Containment, Approval & Supervision Fields

- **`kill_switch`**: `enabled`, `listen` (admin API bind address, requires bearer token), `sentinel_file`, `api_token`, `api_token_file`, `message`, `health_exempt`, `metrics_exempt`, `api_exempt`, `close_existing` (default `true` — tears down tracked open connections on activation), `allowlist_cidrs`. **`enabled: true` is an active global deny-all switch at startup**, not just an API enable flag. Set it to `false` for normal operation and activate the switch through the authenticated API or a sentinel file.
- **`containment`**: `enabled`, `default_duration_seconds` (default `600`), `max_duration_seconds` (default `86400`), `max_contained` (default `1000`, fails closed when saturated without evicting active containment), `block_all_on_hard` (default `true`), `prohibited_actions` (optional action/transport overrides for `soft` tier).
- **`approvals`**: `enabled`, `ttl_seconds` (default `300`, max `86400`), `max_pending` (default `256`), `state_file` (optional `0600` atomic JSON store), `require_policy_match` (default `true`), `allow_interactive_tty` (default `false`).
- **`adaptive_enforcement` & `airlock`**: Automatic escalation thresholds and `on_elevated` / `on_high` / `on_critical` airlock tier mapping (`none`, `soft`, `hard`) with `soft_minutes`, `hard_minutes`, `drain_minutes` timers.
- **`sandbox`**: Child process supervision limits (`enabled`, `strict`, `best_effort`, `workspace`, `max_open_files` default `4096`, `max_file_size_mb` default `1024`, `max_memory_mb`, `graceful_shutdown_seconds` default `5`, `disable_core_dumps` default `true`, `kill_process_tree` default `true`, `clean_env` default `true`).

## Phase 5 Evidence & Flight Recorder Fields

- **`evidence`**: Canonical Phase 5 configuration (`enabled` defaulting `true` with no silent auto-directory creation when `storage_path` is empty, `storage_path`, `signing_key_path`, `public_key_path`, `trusted_public_keys`, `recording_policy`: `all` | `blocks_only` | `security_events` | `none`, `retention_days` default `30`, `maximum_storage_bytes` default `100 MiB`, `fsync_policy`: `every_entry` | `checkpoint` | `none`, `export_directory`, `verification_required`, and `fail_policy`: `warn` | `fail_closed`, default `fail_closed`).
- **`flight_recorder`**: Retained for backward compatibility (`enabled`, `dir`, `signing_key_path`, `require_receipts`, `checkpoint_interval` default `1000`, `redact` default `true`, `sign_checkpoints` default `true`, `max_entries_per_file` default `10000`). `Config.EffectiveEvidence()` reconciles `evidence` and `flight_recorder` cleanly and rejects conflicting definitions across both blocks at validation time.

## Phase 6 Remote Evidence Delivery Fields

- **`evidence.remote`**: Authenticated forwarding of recorded entries to independent destinations. Fields: `enabled` (default `false`), `delivery_policy` (`best_effort` | `fail_closed`, default `best_effort`), `queue_dir` (required when enabled), `max_queue_depth` (default `10000`), `max_attempts` (default `8`), `initial_backoff_ms` (default `250`), `max_backoff_ms` (default `30000`), `request_timeout_seconds` (default `10`), `max_request_bytes` (default `1048576`), `drain_timeout_seconds` (default `10`), `publish_checkpoints` (default `true`), `checkpoint_interval` (default `1000`), `allow_private_networks` (default `false`), `allow_insecure_http` (default `false`), `ca_file`, and `sinks[]`.
- **`evidence.remote.sinks[]`**: `name`, `type` (`https` | `webhook` | `object_store`), `url`, `token_file`, `aws_credentials_file`, `require_ack`. Every sink must use `token_file` or `aws_credentials_file`; plain HTTP and embedded URL credentials are rejected unless `allow_insecure_http` is explicitly enabled. See [remote-evidence.md](remote-evidence.md).

## Phase 7 Content, Streaming & MCP Intelligence Fields

- **`streaming_inspection`**: `enabled` (default `true`), `action` (`block`, `warn`, `strip`, `allow`; empty inherits `response_scanning.action`), `max_event_bytes` (default `1048576`), `max_total_bytes` (default `10485760`, must be >= `max_event_bytes`), `window_bytes` (default `512`, range `[32, 65536]`), `max_events` (default `100000`), `idle_timeout_seconds` (default `60`). Streaming `strip` fails closed as block. See `docs/response-streaming-security.md`.
- **`mcp_tool_scanning.persist_baseline`**: Persist the canonical tool baseline under `mcp_tool_policy.quarantine_dir` keyed by server target (`false` by default). Approve with `watchman mcp baseline approve` and inspect with `watchman mcp baseline status`.
- **`tool_chain_detection.taint_ttl_seconds`**: Lifetime of hash-only tool-output taint entries per session (default `900`).
- **`request_body_scanning.content_entropy_*`**: Existing content entropy settings now use structured tokenization (JSON separators and assignments) and also apply to MCP argument/result text when enabled.

Example configuration (passes `watchman` configuration validation):

```yaml
version: 1
streaming_inspection:
  enabled: true
  action: block
  max_event_bytes: 1048576
  max_total_bytes: 10485760
  window_bytes: 512
  max_events: 100000
  idle_timeout_seconds: 60
mcp_tool_scanning:
  detect_drift: true
  persist_baseline: true
  new_tool_admission: withhold
tool_chain_detection:
  enabled: true
  action: warn
  max_gap: 3
  taint_ttl_seconds: 900
```

## Path Resolution, Runtime Credentials & Policy Hashing

- Relative paths resolve relative to the configuration file's directory; `file_sentry.watch_paths` rejects `..` traversal outside that directory.
- `kill_switch.api_token` and `kill_switch.api_token_file` are mutually exclusive in YAML. `WATCHMAN_KILLSWITCH_API_TOKEN` takes precedence at runtime. When `watchman check --resolve-runtime-credentials` runs, `kill_switch.api_token_file` is checked via `securefile.Read` (`0o037`).
- `Config.Hash()` hashes raw config bytes; `Config.CanonicalPolicyHash()` computes a formatting-invariant SHA-256 over semantic policy fields.
