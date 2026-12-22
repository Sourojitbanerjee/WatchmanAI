# Watchman Configuration Guide

Watchman configuration is one YAML document with `version: 1`. The loader uses
strict field checking. Unknown keys, wrong types, trailing YAML documents, and
non-finite numbers (`NaN`, `Inf`) fail at load time.

Validate every configuration change:

```bash
watchman check --config watchman.yaml
```

## Generating a configuration

```bash
watchman presets
watchman generate config --preset balanced -o watchman.yaml
watchman check --config watchman.yaml
```

| Preset | Mode | Default action | Reachability |
|---|---|---|---|
| `strict` | `strict` | `block` | Allowlist-only (5 allowlist, 6 blocklist) |
| `balanced` | `balanced` | `warn` | Blocklist posture (6 blocklist, 6 allowlist available) |
| `audit` | `audit` | `warn` (ordinary findings; safety controls still enforced) | Audit/blocklist (6 blocklist, allowlist not enforced) |
| `claude-code` | `balanced` | `block` | Blocklist posture (6 blocklist, 9 allowlist available) |
| `cursor` | `balanced` | `block` | Blocklist posture (6 blocklist, 9 allowlist available) |
| `generic-agent` | `balanced` | `warn` | Blocklist posture (6 blocklist, 6 allowlist available) |
| `hostile-model` | `strict` | `block` | Allowlist-only (1 allowlist, 6 blocklist) |

`watchman presets` prints this table for your binary.

## Security-boolean defaults

These fields default to `true` when omitted or set to YAML `null`. Only an
explicit `false` disables them:

`enforce`, `dlp.enabled`, `dlp.scan_env`, `ssrf.fail_closed`,
`ssrf.block_metadata`, `forward_proxy.sni_verification`,
`flight_recorder.enabled`, `response_scanning.enabled`,
`request_body_scanning.enabled`, and `seed_phrase_detection.enabled`.

`mode: audit` does not disable blocking by itself. Set `enforce: false` for an
audit-only posture. `watchman check` warns when `mode: audit` is combined with
`enforce: true`.

## Top-level fields

### Identity and policy

| Field | Type | Default | Purpose |
|---|---|---|---|
| `version` | int | `1` | Configuration format version. |
| `mode` | string | `balanced` | One of `strict`, `balanced`, `audit`, `permissive`. |
| `enforce` | bool | `true` | Enable blocking enforcement. |
| `explain_blocks` | bool | `false` | Add remediation hints to block responses. |
| `api_allowlist` | list of host patterns | 6 API hosts | Allowed outbound API hosts. |
| `trusted_domains` | list | empty | Domains trusted by policy checks. |
| `internal` | list of CIDRs | built-in private ranges | Internal network ranges. |
| `suppress` | list | empty | Suppress a rule on a path pattern. Each entry has `rule`, `path`, `reason`. |

### `fetch_proxy`

| Field | Default | Purpose |
|---|---|---|
| `listen` | `127.0.0.1:8888` | `/fetch` listen address. |
| `timeout_seconds` | `30` | Upstream request timeout. |
| `max_response_mb` | `10` | Response size limit. |
| `user_agent` | `Watchman Fetch/1.0` | Outbound User-Agent. |
| `monitoring.max_url_length` | `8000` | Maximum URL length. |
| `monitoring.entropy_threshold` | `4.5` | URL entropy threshold. |
| `monitoring.subdomain_entropy_threshold` | `4.0` | Subdomain entropy threshold. |
| `monitoring.max_requests_per_minute` | `60` | Request rate limit. |
| `monitoring.max_data_per_minute` | unset | Data budget per minute. |
| `monitoring.blocklist` | 6 patterns | Blocked URL patterns. |
| `monitoring.subdomain_entropy_exclusions` | package hosts | Hosts exempt from subdomain entropy checks. |
| `monitoring.query_entropy_exclusions` | empty | Query names exempt from entropy checks. |
| `monitoring.path_entropy_exclusions` | empty | Entries with `host`, `path_prefix`, `reason`. |
| `monitoring.scan_nested_urls` | `true` | Scan URLs inside query values. |

### `forward_proxy`

Fields: `enabled` (default `false`), `listen`, `max_tunnel_seconds` (default
`300`), `idle_timeout_seconds` (default `120`), `sni_verification` (default
`true`), `sni_require_tls` (default `false`), `connect_ports` (allowed
`CONNECT` ports).

### `websocket_proxy`

Fields: `enabled` (`false`), `max_message_bytes` (`1048576`),
`max_concurrent_connections` (`128`), `scan_text_frames` (`true`),
`allow_binary_frames` (`false`), `forward_cookies` (`false`),
`strip_compression` (`true`), `max_connection_seconds` (`3600`),
`idle_timeout_seconds` (`300`), `origin_policy` (`rewrite` or `forward`,
default `rewrite`), `content_entropy_exclusions`.

### `tls_interception`

Fields: `enabled` (`false`), `ca_cert_path`, `ca_key_path`,
`passthrough_domains` (`["*.googlevideo.com"]`), `cert_ttl` (`24h`),
`cert_cache_size` (`10000`), `max_response_bytes` (`5 MiB`).

### `ssrf`

| Field | Default | Purpose |
|---|---|---|
| `allow_private_ips` | `false` | Allow private IP destinations. Warned by `check`. |
| `block_metadata` | `true` | Block cloud metadata addresses. |
| `dns_timeout_seconds` | `5` | DNS timeout. |
| `fail_closed` | `true` | Block when DNS resolution fails. |
| `ip_allowlist` | empty | CIDRs allowed inside private ranges. |

`ip_allowlist` rejects invalid CIDRs, `/0`, host bits, and any range that
overlaps immutable metadata ranges (`169.254.0.0/16`, `168.63.129.16/32`,
`100.100.100.200/32`, `fd00:ec2::254/128`, `::ffff:169.254.0.0/112`).

### `dns`

Fields: `servers`, `timeout_seconds` (`5`), `max_ips_per_host` (`16`),
`host_overrides` (hostname to IP list; for tests and internal integration).

### `dlp`

Fields: `enabled` (`true`), `scan_env` (`true`), `secrets_file`,
`min_env_secret_length` (`16`, default `16`), `include_defaults` (`true`),
`card_bare_action` (`block`), `patterns`, `github_enterprise_hosts`,
`gitlab_hosts`.

Each `patterns` entry has `name`, `regex`, `severity`, `action`, `validator`,
`keywords`, `keyword_window`, `exempt_domains`. Validators: `luhn`, `mod97`,
`aba`, `wif`, `dea`, `npi`, `bech32`, `base58check`, `eip55`, `solana`.

### `canary_tokens`

Fields: `enabled` (`false`), `tokens` (list of `name`, `value`, `env_var`).
Token values are excluded from status and diagnostic JSON output.

### `seed_phrase_detection`

Fields: `enabled` (`true`), `min_words` (`12`), `verify_checksum` (`true`).

### `request_body_scanning`

Fields: `enabled` (`true`), `action` (`warn`), `max_body_bytes` (`5 MiB`),
`scan_headers` (`true`), `header_mode` (`sensitive` or `all`),
`sensitive_headers`, `content_entropy_enabled` (`true`),
`content_entropy_action` (`warn`), `content_entropy_threshold` (`4.5`),
`content_entropy_min_length` (`32`), `content_entropy_exclusions`.

### `response_scanning`

Fields: `enabled` (`true`), `action` (`warn`), `max_scan_bytes` (`10 MiB`),
`include_defaults` (`true`), `patterns` (entries with `name`, `regex`,
`action`), `exempt_domains`. Exempt domains apply only to configurable
non-core patterns.

### `rules`

Fields: `rules_dir`, `min_confidence` (`medium`), `include_experimental`
(`false`), `allow_degraded` (`false`), `trust_embedded_keys` (`true`),
`allow_unversioned_bundle_load` (`true`), `disabled`, `trusted_keys` (entries
with `name`, `public_key`, `tier`). Trusted keys are 64-character lowercase hex
Ed25519 keys.

### `streaming_inspection`

Fields: `enabled` (`true`), `action` (empty inherits
`response_scanning.action`), `max_event_bytes` (`1 MiB`), `max_total_bytes`
(`10 MiB`), `window_bytes` (`512`, range `32` to `65536`), `max_events`
(`100000`), `idle_timeout_seconds` (`60`).

### `mcp_input_scanning`

Fields: `enabled` (`true`), `action` (`warn`), `on_parse_error` (`block`),
`response_timeout_seconds`.

### `mcp_tool_scanning`

Fields: `enabled` (`true`), `action` (`warn`), `new_tool_admission`
(`admit` or `withhold`), `detect_drift` (`false`), `persist_baseline`
(`false`).

### `mcp_tool_policy`

Fields: `enabled` (`false`), `default_action` (`allow`), `quarantine_dir`
(default temp directory), `rules`.

Each rule has `tool`, optional `arg_pattern`, `arg_key`, `arg_type`,
`arg_value_in`, `action`, and `reason`.

### `mcp_session_binding`

Fields: `enabled` (`false`), `max_sessions` (`256`), `unknown_tool_action`,
`no_baseline_action`.

### `tool_chain_detection`

Fields: `enabled` (`false`), `action` (`warn`), `max_gap` (`3`),
`taint_ttl_seconds` (`900`), `patterns` (entries with `name`, `sequence`,
`severity`, `action`).

### `a2a_scanning`

Fields: `enabled` (`false`), `action` (`warn`), `scan_agent_cards` (`true`),
`detect_card_drift` (`true`).

### `browser_shield`

Fields: `enabled` (`false`), `strictness` (`standard` or `strict`),
`max_shield_bytes` (`5 MiB`), `oversize_action` (`scan_head`, `block`, or
`allow`), `strip_extension_probing` (`true`), `strip_hidden_traps` (`true`),
`strip_tracking_pixels` (`true`), `exempt_domains`.

### `media_policy`

Fields: `enabled` (`true`), `strip_audio_video` (`true`), `strip_metadata`
(`true`), `allowed_types`, `max_bytes` (`10 MiB`).

### `request_policy`

Optional block. Fields: `enabled`, `on_parse_error`, `on_opaque_operation`,
`on_undecodable_encoding`, `rules`.

Each rule has `name`, `route` (`hosts`, `methods`, `path_prefix`,
`path_pattern`, `content_type`), `action`, `reason`, `shadow`,
`graphql_operation`, `graphql_field_pattern`, `discriminator_field`,
`discriminator_values`.

### `kill_switch`

| Field | Default | Purpose |
|---|---|---|
| `enabled` | `false` | Start in global deny-all mode when `true`. |
| `listen` | empty | Admin API listen address. |
| `sentinel_file` | empty | File whose presence activates the switch. |
| `api_token` / `api_token_file` | empty | Admin bearer token. Mutually exclusive. |
| `message` | empty | Message returned to blocked clients. |
| `health_exempt` | `true` | Allow health checks. |
| `metrics_exempt` | `true` | Allow metrics scrapes. |
| `api_exempt` | `true` | Allow admin API calls. |
| `close_existing` | `true` | Close tracked open connections on activation. |
| `allowlist_cidrs` | empty | CIDRs exempt from the switch. |

`WATCHMAN_KILLSWITCH_API_TOKEN` takes precedence at runtime. A token file must
be a regular file with mode `0600`.

### `containment`

Fields: `enabled` (`false`), `default_duration_seconds` (`600`),
`max_duration_seconds` (`86400`), `max_contained` (`1000`), `block_all_on_hard`
(`true`), `prohibited_actions`.

### `approvals`

Fields: `enabled` (`false`), `ttl_seconds` (`300`, maximum `86400`),
`max_pending` (`256`), `state_file`, `require_policy_match` (`true`),
`allow_interactive_tty` (`false`).

### `adaptive_enforcement`

Fields: `enabled` (`false`), `level_duration_seconds` (`300`),
`deescalation_check_seconds` (`30`), `cooperative_tool_downweight` (`true`).

### `session_profiling`

Fields: `enabled` (`false`), `anomaly_action` (`warn`), `domain_burst` (`5`),
`window_minutes` (`5`), `max_sessions` (`1000`), `session_ttl_minutes` (`30`),
`cleanup_interval_seconds` (`60`).

### `airlock`

Fields: `enabled` (`false`), `triggers.on_elevated` (`none`),
`triggers.on_high` (`soft`), `triggers.on_critical` (`hard`),
`timers.soft_minutes` (`10`), `timers.hard_minutes` (`5`),
`timers.drain_minutes` (`2`).

### `sandbox`

Fields: `enabled` (`false`), `strict` (`false`), `best_effort` (`false`),
`workspace`, `max_open_files` (`4096`), `max_memory_mb`, `max_file_size_mb`
(`1024`), `graceful_shutdown_seconds` (`5`), `disable_core_dumps` (`true`),
`kill_process_tree` (`true`), `clean_env` (`true`).

### `file_sentry`

Fields: `enabled` (`false`), `best_effort` (`false`), `watch_paths`,
`scan_content` (`true`), `ignore_patterns`, `action` (`warn`), `max_file_bytes`
(`10 MiB`). `watch_paths` rejects `..` traversal outside the configuration
directory.

### `flight_recorder`

Backward-compatible evidence block. Fields: `enabled` (`true`), `dir`,
`signing_key_path`, `require_receipts` (`false`), `checkpoint_interval`
(`1000`), `redact` (`true`), `sign_checkpoints` (`true`),
`max_entries_per_file` (`10000`).

### `evidence`

| Field | Default | Purpose |
|---|---|---|
| `enabled` | `true` | Enable evidence recording. |
| `storage_path` | empty | Flight-recorder storage directory. |
| `signing_key_path` | empty | Ed25519 private key for receipts. |
| `public_key_path` | empty | Matching public key. |
| `trusted_public_keys` | empty | Public keys trusted to verify receipts. |
| `recording_policy` | `all` | One of `all`, `blocks_only`, `security_events`, `none`. |
| `retention_days` | `30` | Retention period. |
| `maximum_storage_bytes` | `100 MiB` | Storage limit. |
| `fsync_policy` | `every_entry` | One of `every_entry`, `checkpoint`, `none`. |
| `export_directory` | empty | Default export directory. |
| `verification_required` | `false` | Require verification before use. |
| `fail_policy` | `fail_closed` | One of `fail_closed`, `warn`. |
| `remote` | nested | Remote delivery settings. |

`evidence` and `flight_recorder` are reconciled into one effective policy.
Conflicting definitions across both blocks fail validation.

#### `evidence.remote`

Fields: `enabled` (`false`), `delivery_policy` (`best_effort` or `fail_closed`,
default `best_effort`), `queue_dir` (required when enabled), `max_queue_depth`
(`10000`), `max_attempts` (`8`), `initial_backoff_ms` (`250`), `max_backoff_ms`
(`30000`), `request_timeout_seconds` (`10`), `max_request_bytes` (`1048576`),
`drain_timeout_seconds` (`10`), `publish_checkpoints` (`true`),
`checkpoint_interval` (`1000`), `allow_private_networks` (`false`),
`allow_insecure_http` (`false`), `ca_file`, `sinks`.

Each sink has `name`, `type` (`https`, `webhook`, or `object_store`), `url`,
`token_file`, `aws_credentials_file`, and `require_ack`. Every sink needs
`token_file` or `aws_credentials_file`. Plain HTTP and URL credentials are
rejected unless `allow_insecure_http` is `true`.

### `logging`

Fields: `format` (`json`), `output` (`stdout`), `file`, `level` (`info`),
`include_allowed` (`true`), `include_blocked` (`true`).

### Metrics and `emit`

- `metrics_listen`: metrics listener address. Empty disables metrics.
- `metrics_token_file`: bearer token file for metrics.
- `metrics_allow_remote`: allow a non-loopback metrics bind (default `false`).
- `emit.queue_size` (`1024`), `emit.max_retries` (`3`), `emit.min_level`
  (`info`).
- `emit.webhook`: `enabled`, `url`, `token_file`, `ca_file`.
- `emit.syslog`: `enabled`, `network` (`udp`), `address`, `tag` (`watchman`),
  `tls`, `ca_file`.
- `emit.splunk`: `enabled`, `url`, `token_file`, `index`, `source`,
  `sourcetype`, `ca_file`.
- `emit.elastic`: `enabled`, `url`, `token_file`, `index`, `ca_file`.
- `emit.otlp`: reserved fields `enabled` and `endpoint`. OpenTelemetry export is
  not implemented.

### `health_watchdog`

Fields: `enabled` (`true`), `interval_seconds` (`2`).

### `runtime_limits`

| Field | Default |
|---|---|
| `max_concurrent_connections` | `2048` |
| `max_concurrent_http_requests` | `512` |
| `max_per_session_connections` | `64` |
| `max_header_bytes` | `65536` |
| `read_header_timeout_seconds` | `5` |
| `read_timeout_seconds` | `15` |
| `write_timeout_seconds` | `30` |
| `idle_timeout_seconds` | `120` |
| `shutdown_timeout_seconds` | `5` |
| `max_queued_work` | `1024` |
| `max_pending_evidence` | `10000` |

## Path resolution, runtime credentials, and hashing

- Relative paths resolve from the directory that contains the configuration
  file.
- `kill_switch.api_token` and `kill_switch.api_token_file` are mutually
  exclusive in YAML. `WATCHMAN_KILLSWITCH_API_TOKEN` takes precedence at
  runtime.
- `watchman check --resolve-runtime-credentials` reads and verifies referenced
  runtime credential files, including token file permissions.
- `watchman check` prints the raw configuration hash and the canonical policy
  hash. The raw hash covers the file bytes. The canonical hash is a
  formatting-invariant SHA-256 over semantic policy fields.

## Example: local MCP policy

```yaml
version: 1

mode: balanced
enforce: true

mcp_input_scanning:
  enabled: true
  action: block
  on_parse_error: block

mcp_tool_scanning:
  enabled: true
  action: warn
  detect_drift: true

mcp_tool_policy:
  enabled: true
  default_action: allow
  rules:
    - tool: "^dangerous_tool$"
      action: block
      reason: "destructive tool is blocked by the example policy"

response_scanning:
  enabled: true
  action: block

dlp:
  enabled: true
  scan_env: false
  include_defaults: true
```

See `examples/quickstart/watchman.yaml` for the complete tested example.
