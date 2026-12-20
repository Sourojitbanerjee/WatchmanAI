# WatchmanAI Phase 8.6 — Security Policy Integrity & Control-Plane Protection

## 1. Scope

This document describes the Phase 8.6 security policy integrity controls added around:

- Configuration loading, parsing, defaults, and validation.
- Runtime configuration and policy update paths.
- Enforcement decision propagation and policy precedence.
- MCP and proxy policy snapshots.
- Approval lifetime across policy changes.
- Administrative control-plane endpoints (`kill switch`, `containment`, `approvals`).
- Policy change audit and evidence recording.

Existing APIs, existing security defaults, KILL_SWITCH, CONTAIN, and REQUIRE_APPROVAL behavior remain compatible. No duplicate policy engine was introduced.

## 2. Configuration Integrity

### 2.1 File and path integrity (`internal/config/load.go`, `internal/cliutil/config.go`)

- Configuration files are checked with `os.Lstat` before and after reading. Symlinks are rejected, including when supplied through `WATCHMAN_CONFIG`, `$XDG_CONFIG_HOME`, or `~/.config`.
- Files must be regular files and within `MaxConfigFileBytes`.
- On Unix, configuration files must not be writable by group or other (`mode & 0o022 == 0`) and must be owned by root, the invoking user, or `watchman-proxy`.
- Stable-read checks verify the opened file descriptor matches the pre-open `Lstat` identity (`os.SameFile`), and verify size, modification time, mode, ownership, and non-symlink status after reading. This closes the obvious replace/symlink TOCTOU window.
- `file_sentry.watch_paths` relative entries that escape the configuration directory remain rejected (absolute paths remain allowed as documented).
- `cliutil.ConfigPathIsSecure` and config discovery now reject symlinks instead of following them.

### 2.2 YAML ambiguity rejection (`internal/config/policy_integrity.go`)

Before typed decoding with strict known fields, the YAML node tree is checked for:

- Anchors and aliases.
- Merge keys (`<<`).
- Complex mapping keys.
- Duplicate mapping keys.
- Excessive nesting depth and node count.

Multi-document YAML, unknown fields, and non-finite floats remain rejected by existing checks.

### 2.3 Policy rule integrity (`internal/config/policy_integrity.go`, `internal/config/validate.go`)

The loader rejects contradictory or ambiguous operator policy definitions before defaults are merged and again during validation:

- Custom DLP and response-scanning patterns cannot override immutable core pattern names (case-insensitive).
- DLP, response-scanning, and tool-chain pattern names must be unique.
- Duplicate suppress entries (same rule and path) are rejected.
- `request_policy` rule names must be unique; identical normalized match criteria (host/method order and case normalized) cannot map to different actions or be duplicated.
- `mcp_tool_policy` rules cannot duplicate or conflict for the same tool/argument matcher.
- `mode: strict` with `enforce: false` is rejected. `audit`/`balanced` with `enforce: false` remains supported as documented for audited non-blocking operation, and immutable safety-floor blocks remain non-downgradable.

Invalid configuration fails the load; it never produces a partially defaulted weaker config.

### 2.4 Environment overrides

- `WATCHMAN_KILLSWITCH_API_TOKEN` resolution remains supported. The token value is not copied into YAML fields and does not alter the canonical policy hash.
- `WATCHMAN_CONFIG` remains supported for path discovery but symlink, permission, and ownership checks apply.
- No new environment variables or overrides were introduced.

## 3. Policy Consistency and Fail-Closed Evaluation

- `decision.Combine` always selects the strictest known verdict by fixed precedence (`ALLOW < WARN < REQUIRE_APPROVAL < BLOCK < CONTAIN < KILL_SWITCH`).
- Unknown/unsupported verdicts, forged `ALLOW` with `Allowed: false`, forged `BLOCK` with `Allowed: true`, and contradictory combined decisions fail closed to `BLOCK`.
- `decision.BoundaryAdapter` fails closed on unsupported verdicts and preserves immutable floor blocks (SSRF metadata/rebinding, MCP parse errors, approval replay/expiry/mismatch).
- Unknown HTTP `request_policy` and MCP tool-policy actions fail closed. `reqpolicy.NewMatcher` and `mcp/policy.New` reject invalid actions directly, not only through config validation.
- MCP tool argument traversal now sorts map keys so evaluation/evidence order is deterministic. First-match rule precedence remains deterministic by document order.
- Request-policy and MCP policy matching remain first-match by configured order.

## 4. Runtime Policy Updates and Isolation

### 4.1 Enforcement engine (`internal/enforce/engine.go`)

- Added serialized `UpdateConfigWithActor(cfg, actor, reason)` and `UpdateConfigChecked(cfg)`. `UpdateConfig` remains as a compatibility wrapper.
- A candidate is cloned and fully validated before any state change.
- Reload flow:
  1. Preflight kill switch boundaries with `PrepareReload` (old and new kill-switch sources both honored).
  2. Update approval configuration; invalidate stale pending/approved grants when the canonical policy hash changed.
  3. Persist policy-change audit/evidence. Under evidence `fail_closed`, failure aborts the reload before swap.
  4. Atomically store the active config, reload kill switch, and update containment.
- Any failure calls `KillSwitch.AbortReload` and leaves the previous config active.
- `Apply` now always derives the policy hash from the active authoritative config. Callers cannot spoof `d.PolicyHash` to bypass approval binding.

### 4.2 Approval invalidation (`internal/approval/approval.go`)

- `Manager.UpdateConfig` applies validated approval settings during reload, persists state atomically, and expires all `pending`/`approved` records when the policy hash changes.
- Expiration is rolled back if durable state save fails.
- Live reload cannot disable `approvals.require_policy_match` when it is currently enabled and cannot move `approvals.state_file`.
- Stale grants therefore cannot authorize after a policy change, including after reopening the persisted state file.

### 4.3 Proxy and MCP snapshots

- `proxy.Proxy` now keeps an immutable `proxyPolicySnapshot` containing config, compiled request-policy matcher, and scanner. `ReqPolicy`, `effectiveConfig`, and internal scanner access read the same snapshot; internal HTTP/MCP/WS paths use the snapshot accessor.
- `Proxy.UpdateConfig` validates/clones the candidate, compiles the new matcher, delegates to the engine reload, and only then swaps config/scanner/matcher. Any error leaves all previous state unchanged.
- `mcp.Inspector` clones the starting config and stores an atomic policy snapshot (config, compiled tool policy, chain matcher). `Inspector.UpdateConfig` validates, recompiles, and swaps atomically; if attached to an enforcement engine it updates that engine first and leaves its own state unchanged on failure.
- Public compatibility fields remain populated for existing callers/tests.

## 5. Control-Plane Protection

- Admin API remains on its dedicated listener and requires a configured bearer token (503 when unconfigured, 401 missing/invalid, 429 after repeated failures).
- Admin requests now pass `protocol.ValidateRequest` (ambiguous framing, duplicate Host, malformed requests rejected with 400 before auth).
- Bearer comparison uses SHA-256 digests in constant time, avoiding length timing differences.
- Missing and invalid bearer tokens both emit `admin_auth_failed` audit events without logging token values.
- Admin handlers fail closed with 503 when KillSwitch, Containment, or Approvals is not configured.
- Validation added for containment duration range and existing strict JSON body decoding (duplicate/folded keys, size limit, unknown fields).
- Approval action paths reject traversal-like IDs and extra path segments.
- Untrusted proxy/MCP traffic cannot call the admin listener or mutate policy: no live HTTP config-reload route was added.

## 6. Policy Change Audit and Evidence

Audit and evidence now record policy lifecycle events (`internal/enforce/engine.go`, `internal/audit/audit.go`):

- `policy_config_updated` (allow verdict, old/new policy hashes, actor, mode, enforce flag, reason)
- `policy_config_rejected` (block verdict, validation failure detail)
- `policy_config_reload_failed` (block verdict, rollback failure detail)
- `approval_policy_invalidated` (from approval manager when stale grants are expired)

`policy_` events are treated as control lifecycle events in audit filtering and evidence recording policies. Messages contain only actor/reason/hash/mode metadata and sanitized error detail; credentials, tokens, and configuration contents are not logged. Evidence uses the existing `policy_enforcement` receipt category.

Administrative overrides continue to use existing `killswitch_*`, `containment_*`, and `approval_*` audit/evidence events.

## 7. Adversarial Test Coverage

| Requirement | Test location |
|---|---|
| Malformed policy files / YAML ambiguity | `internal/config/phase8_6_integrity_test.go` |
| Conflicting policy rules | `internal/config/phase8_6_integrity_test.go` |
| Unauthorized policy updates / admin actions | `internal/enforce/phase8_6_test.go` |
| Path traversal (config watch paths, approval path) | `internal/config/phase8_6_integrity_test.go`, `internal/enforce/phase8_6_test.go` |
| Symlink replacement / insecure config file | `internal/config/phase8_6_integrity_test.go`, `internal/cliutil/phase8_6_test.go` |
| Concurrent configuration reloads | `internal/enforce/phase8_6_test.go`, `internal/proxy/phase8_6_test.go`, `internal/mcp/phase8_6_test.go` |
| Partial reload failures | `internal/enforce/phase8_6_test.go`, `internal/proxy/phase8_6_test.go` |
| Environment-variable manipulation | `internal/config/phase8_6_integrity_test.go`, `internal/cliutil/phase8_6_test.go` |
| Policy precedence confusion | `internal/decision/phase8_6_test.go`, `internal/mcp/policy/phase8_6_test.go` |
| Attempted BLOCK downgrade / unsupported verdicts | `internal/decision/phase8_6_test.go`, `internal/enforce/phase8_6_test.go` |
| Stale authorization after policy update | `internal/enforce/phase8_6_test.go`, `internal/approval/phase8_6_test.go` |
| Cross-session policy contamination | `internal/mcp/phase8_6_test.go` (session binding, tools baseline, taint isolation) |
| Invalid emergency-control requests | `internal/enforce/phase8_6_test.go` |
| Policy change audit/evidence | `internal/enforce/phase8_6_test.go` |

Existing config fuzzing (`FuzzConfigLoad`) received anchor, duplicate-key, and conflicting-policy seeds.

## 8. Known Limits and Notes

- On platforms without POSIX permissions/ownership (`!unix`), mode and owner checks are no-ops, but `Lstat` symlink, regular-file, and TOCTOU identity checks remain.
- Live reload is exposed through trusted in-process APIs (`Engine`, `Proxy`, `Inspector`, `approval.Manager`). No unauthenticated or network-reachable reload endpoint was added.
- Existing operator-controlled overrides such as `mode: audit` with `enforce: false` remain allowed because they are explicit configuration, audited via canonical policy hash and policy change events; `mode: strict` cannot be downgraded with `enforce: false`.
- Existing `WATCHMAN_KILLSWITCH_API_TOKEN` environment override behavior is preserved.
