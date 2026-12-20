# WatchmanAI Phase 8.6 Completion Report
## Security Policy Integrity & Control-Plane Protection

### 1. Summary

Phase 8.6 hardened WatchmanAI's configuration loading, policy integrity checks, runtime policy updates, enforcement precedence, approval freshness, admin control-plane handling, and policy change auditing.

All implementation work is limited to Phase 8.6. No Phase 8.7 code was started. Existing APIs and KILL_SWITCH / CONTAIN / REQUIRE_APPROVAL behavior were preserved.

### 2. Implemented Deliverables

#### 2.1 Hardened policy loading and configuration integrity

- `internal/config/policy_integrity.go`
  - YAML anchor/alias, merge-key, complex-key, duplicate-key, depth, and node-count rejection.
  - Case-insensitive core DLP / response pattern override rejection.
  - Duplicate pattern, suppress, and tool-chain names rejection.
  - Request-policy duplicate name and identical-matcher duplicate/conflict rejection.
  - MCP tool-policy duplicate/conflicting matcher rejection.
- `internal/config/file_security_unix.go`, `file_security_other.go`
  - Unix config group/world-write rejection and owner trust checks (root, invoking user, `watchman-proxy`).
- `internal/config/load.go`
  - `Lstat`-based symlink rejection, trust validation, regular-file checks, and full pre/post TOCTOU identity/size/mtime/mode/trust checks.
- `internal/config/validate.go`
  - Raw and post-default integrity checks; `mode: strict` + `enforce: false` rejection.
- `internal/config/canonical.go`
  - Deep-clone fix for remote evidence sinks.
- `internal/cliutil/config.go`
  - Symlink rejection in `ConfigPathIsSecure`, discovery, and strict discovery.

#### 2.2 Policy consistency and deterministic evaluation

- `internal/decision/decision.go`
  - `Combine` normalizes unknown verdicts and contradictory allow/deny states to BLOCK.
  - `BoundaryAdapter` fails closed on unknown verdicts and strengthens non-downgradable reason codes.
  - `FromResponseScan` unknown action now blocks.
  - `IsKnownVerdict` helper added.
- `internal/enforce/engine.go`
  - Unknown verdicts fail closed to BLOCK.
  - Policy hash in `Apply` is always authoritative from active config.
- `internal/reqpolicy/reqpolicy.go`, `internal/mcp/policy/policy.go`
  - Direct matcher/policy constructors reject invalid actions and parse-error modes.
  - Unknown policy actions fail closed on evaluation.
  - MCP tool argument map traversal is sorted for deterministic evaluation/evidence order.
- `internal/mcp/jsonrpc/jsonrpc.go`
  - Sorted field extraction for deterministic evidence output.

#### 2.3 Runtime policy updates and stale-state protection

- `internal/enforce/engine.go`
  - Serialized validated reload API: `UpdateConfigWithActor`, `UpdateConfigChecked`; `UpdateConfig` compatibility wrapper.
  - Preflight kill-switch reload, abort on failure, approval invalidation, audit/evidence before swap, atomic config swap.
- `internal/approval/approval.go`
  - `Manager.UpdateConfig` updates TTL/limits/binding setting, invalidates pending/approved grants on policy hash change, persists atomically with rollback, refuses live disable of policy binding or state-file move.
- `internal/proxy/proxy.go` (+ internal scanner access updates in `forward.go`, `pipeline.go`, `websocket.go`, `sse_stream.go`)
  - Atomic config/matcher/scanner snapshot; validated `UpdateConfig` delegates to engine and rolls back cleanly on failure; adapter reads synchronized.
- `internal/mcp/inspect.go`, `proxy_http.go`, `proxy_stdio.go`
  - Config cloning on construction, atomic inspector policy snapshot (config/tool policy/chains), validated `UpdateConfig`, synchronized adapter access, snapshot reads for streaming/session config.

#### 2.4 Control-plane authorization hardening

- `internal/enforce/admin_api.go`
  - `protocol.ValidateRequest` on admin requests.
  - SHA-256 constant-time bearer comparison.
  - `admin_auth_failed` audit for missing and invalid tokens.
  - Nil subsystem checks return 503.
  - Containment duration range validation.
  - Existing strict JSON decoding, duplicate/folded key checks, body cap, brute-force rate limiting, path validation retained.

#### 2.5 Policy change audit integration

- `internal/enforce/engine.go`
  - `policy_config_updated`, `policy_config_rejected`, `policy_config_reload_failed` audit events and evidence entries (category `policy_enforcement`), with old/new policy hashes, actor, mode, enforce flag, and sanitized reason/detail.
  - Evidence persistence before active policy swap; fail-closed evidence failure aborts reload.
- `internal/audit/audit.go`
  - `policy_` lifecycle events exempt from include-filter suppression.
- `internal/enforce/engine.go`
  - `shouldRecordEvidence` records `policy_` lifecycle events under all recording policies.

#### 2.6 Tests added

- `internal/config/phase8_6_integrity_test.go`
- `internal/cliutil/phase8_6_test.go`
- `internal/enforce/phase8_6_test.go`
- `internal/approval/phase8_6_test.go`
- `internal/decision/phase8_6_test.go`
- `internal/mcp/phase8_6_test.go`
- `internal/mcp/policy/phase8_6_test.go`
- `internal/proxy/phase8_6_test.go`
- `internal/config/fuzz_test.go` (additional adversarial seeds)

#### 2.7 Documentation

- `docs/security/phase-8.6-policy-integrity.md`
- `docs/security/phase-8.6-completion-report.md`

### 3. Verification Results

Executed on macOS (`darwin/arm64`, Go toolchain in workspace):

| Check | Command | Result |
|---|---|---|
| Formatting | `gofmt -w internal` (no remaining diffs in touched Go files) | Pass |
| Static analysis | `go vet ./...` | Exit 0 |
| Full unit/integration tests | `go test -count=1 ./...` | Exit 0 (all packages `ok`) |
| Race tests | `go test -race -count=1 ./...` | Exit 0 (all packages `ok`) |
| Config fuzz seeds | `go test -run=^$ -fuzz=FuzzConfigLoad -fuzztime=2s ./internal/config` | Exit 0 |
| Admin API fuzz seeds | `go test -run=^$ -fuzz=FuzzAdminAPIDecoding -fuzztime=2s ./internal/enforce` | Exit 0 |

Focused packages (`config`, `cliutil`, `approval`, `enforce`, `audit`, `decision`, `proxy`, `reqpolicy`, `mcp/...`) were also run individually before the full suite.

### 4. Completion Criteria Check

- **Untrusted network traffic and agent-controlled inputs cannot modify or override privileged security policies.**
  - Admin API remains a separate authenticated listener with strict request parsing; proxy/MCP paths expose no admin mutation route; policy updates are in-process only; approval action paths are validated; policy hashes are authoritative, not caller-supplied.
- **Configuration failures cannot silently produce weaker security behavior.**
  - Invalid/malformed/ambiguous/conflicting configs fail load; invalid or partially failing reloads preserve the previous active policy and abort kill-switch preflight; stale approvals are durably expired on policy changes; unknown actions/verdicts fail closed; strict mode cannot be combined with `enforce: false`; immutable BLOCK floors remain non-downgradable.

### 5. Limitations / Follow-Up Notes

- POSIX mode/owner checks are Unix-only; non-Unix platforms still enforce symlink/regular-file/TOCTOU checks.
- No network-reachable live config reload endpoint was added; reload correctness is enforced at the in-process `Engine`/`Proxy`/`Inspector`/`approval.Manager` APIs.
- Work remained uncommitted in the working tree; a concurrent worker commit in the shared repository included some of the Phase 8.6 config files. No commit or push was performed by this work.
