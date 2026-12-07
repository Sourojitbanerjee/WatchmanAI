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
- **`dlp`**: `min_env_secret_length` (default `16`), `secrets_file`, `card_bare_action`, `github_enterprise_hosts`, `gitlab_hosts`, and custom `patterns` with `keywords`, `keyword_window`, `validator` (`luhn`, `mod97`, `aba`, `wif`, `dea`, `npi`), and local-only `exempt_domains`.
- **`canary_tokens`**: Synthetic tripwire decoys (`tokens[].name`, `value`, `env_var`); token secret values are excluded (`json:"-"`) from status/diagnostic exports.
- **`response_scanning`**: Prompt-injection regexes, `include_defaults`, `max_scan_bytes`, `action` (`block`, `warn`, `strip`), and local `exempt_domains`.
- **`rules`**: `rules_dir`, `min_confidence`, `include_experimental`, `allow_degraded`, `trust_embedded_keys`, `allow_unversioned_bundle_load`, `disabled`, and `trusted_keys` (64-char lowercase hex Ed25519 keys with optional `tier` binding).

## Phase 3 Mediation & Proxy Configuration

- **`forward_proxy`**: `enabled`, `listen`, `max_tunnel_seconds`, `idle_timeout_seconds`, `sni_verification` (default `true`), `sni_require_tls`, `connect_ports` (allowlisted TCP ports for `CONNECT`).
- **`tls_interception`**: Optional local-CA MITM inspection (`enabled`, `ca_cert_path`, `ca_key_path`, `passthrough_domains`, `cert_ttl`, `cert_cache_size`, `max_response_bytes`).
- **`websocket_proxy`**: `enabled`, `max_message_bytes`, `max_concurrent_connections`, `scan_text_frames` (default `true`), `allow_binary_frames`, `forward_cookies`, `strip_compression` (default `true`), `origin_policy` (`rewrite` or `forward`).
- **`mcp_input_scanning` / `mcp_tool_scanning` / `mcp_tool_policy` / `mcp_session_binding` / `tool_chain_detection`**: Argument/response scanning, tool poisoning + rug-pull drift detection (`detect_drift`, `new_tool_admission`), deterministic tool/arg/shell-normalized policy rules, isolated per-session tool inventory binding, and multi-step attack chain detection.
- **`a2a_scanning` / `browser_shield` / `media_policy` / `request_policy`**: A2A Agent Card & message scanning, HTML/SVG hidden-trap stripping, JPEG/PNG metadata stripping + audio/video gating, and declarative HTTP route/GraphQL/discriminator policies.

## Path Resolution, Runtime Credentials & Policy Hashing

- Relative paths resolve relative to the configuration file's directory; `file_sentry.watch_paths` rejects `..` traversal outside that directory.
- `kill_switch.api_token` and `kill_switch.api_token_file` are mutually exclusive in YAML. `WATCHMAN_KILLSWITCH_API_TOKEN` takes precedence at runtime. When `watchman check --resolve-runtime-credentials` runs, `kill_switch.api_token_file` is checked via `securefile.Read` (`0o037`).
- `Config.Hash()` hashes raw config bytes; `Config.CanonicalPolicyHash()` computes a formatting-invariant SHA-256 over semantic policy fields.
