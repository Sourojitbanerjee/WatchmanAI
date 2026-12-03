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

Security-critical booleans (`enforce`, `dlp.enabled`, `dlp.scan_env`, `ssrf.fail_closed`, `ssrf.block_metadata`, `forward_proxy.sni_verification`, `flight_recorder.enabled`, `response_scanning.enabled`, `request_body_scanning.enabled`, `seed_phrase_detection.enabled`) default to **`true`** when omitted or left YAML `null`/blank. Only an explicit `false` disables them.

Note that `mode: audit` does **not** disable blocking automatically if `enforce` is omitted (`true`). `watchman check` emits an explicit warning when `mode: audit` is combined with `enforce: true`.

## Path Resolution & Containment

- Relative paths for `logging.file`, `dlp.secrets_file`, `rules.rules_dir`, `tls_interception.*`, `kill_switch.*`, and `flight_recorder.*` resolve relative to the configuration file's directory.
- Relative `file_sentry.watch_paths` entries containing `..` traversal outside the configuration directory are rejected; use absolute paths for external directories.

## Runtime Credentials

`kill_switch.api_token` and `kill_switch.api_token_file` are mutually exclusive in YAML. `WATCHMAN_KILLSWITCH_API_TOKEN` takes precedence at runtime. When `watchman check --resolve-runtime-credentials` runs, `kill_switch.api_token_file` is read via `securefile.Read` and fails closed on group-write/world permissions (`0o037`).

## Policy Hashing

`Config.Hash()` digests the raw configuration bytes (`"defaults"` when running with built-in defaults). `Config.CanonicalPolicyHash()` produces a 64-character SHA-256 hex digest over policy-semantic fields while remaining invariant to comments, whitespace, key order, and operational plumbing (`logging`, `metrics_listen`, listener ports, and file paths).
