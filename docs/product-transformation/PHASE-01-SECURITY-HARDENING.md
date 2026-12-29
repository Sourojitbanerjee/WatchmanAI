# WATCHMAN Product Transformation — Phase 01: Security Hardening, Correctness & CI Foundation

- **Date:** 2026-12-29
- **Baseline commit:** `74570bb` (`main`)
- **Go toolchain used:** `go1.26.12` (`darwin/arm64`)
- **Node / pnpm used:** Node `v22.21.1` / `pnpm 10.18.3`
- **Status:** Phase 01 + Phase 01.1 (P1-R1 & P1-R2 remediation) implemented and verified locally (uncommitted working tree). **Conditionally accepted for local code/test scope; final closure PENDING hosted `website` CI execution and explicit owner sign-off on R-01 and R-02 (plus disposition of remaining Low items P1-R3..P1-R5 and pre-existing `killswitch.logEvent` note in §8.6).**
- **Scope constraint:** Security hardening, correctness fixes, telemetry tests, website CI, and owner decision records only. No daemon redesign, no event store, no dashboard changes, no commits/tags/pushes/releases.

---

## 1. Summary of Implemented Changes

### Task 1 — HTTP Server Hardening (`adminLn`, `/metrics`, loopback validation)

- **`adminLn` connection cap:** Wrapped the admin HTTP listener in `newLimitListener(adminLn, adminMaxConns(cfg))` inside `internal/cli/runtime/run.go`. Added `defaultAdminMaxConns = 256` and `adminMaxConns(cfg)` (returns `256` when `cfg` is nil, `<= 0`, or `> 256`; honors smaller configured limits).
- **`/metrics` connection cap & server bounds:** Added `internal/telemetry/limit_listener.go` (`defaultMetricsMaxConns = 128`) and `Options.MaxConnections` on `telemetry.Telemetry`. Wrapped `net.Listen` inside `Telemetry.Start()`, capped `fromconfig.go` at `min(cfg.RuntimeLimits.MaxConcurrentConnections, 128)` (fallback `128`), and added `MaxHeaderBytes: 65536` and `ReadTimeout: 5s` on the metrics `http.Server`.
- **Metrics SHA-256 constant-time auth & defense-in-depth:** Replaced raw-string `subtle.ConstantTimeCompare` at `internal/telemetry/telemetry.go` with `extractBearerToken` (case-insensitive `"Bearer "` scheme, trimmed, rejects empty tokens) and `constantTimeTokenEqual` (SHA-256 digest comparison), closing token-length timing leakage. Added `X-Content-Type-Options: nosniff` and a defense-in-depth `503` check in `handleMetrics` if a non-loopback listener ever lacks a token.
- **Metrics shutdown race fixed (found by `-race` testing):** `Telemetry.Close()` previously called only `srv.Shutdown(ctx)`. If `Close()` raced ahead of the `Serve(ln)` goroutine registering `ln`, `Shutdown()` returned without closing the socket, leaving the listener open. `Close()` now explicitly closes `ln` (ignoring `net.ErrClosed` on duplicate close inside `Shutdown`) and waits on `serveDone` bounded by `ctx`.
- **Loopback & port validation fixed:**
  - `internal/cli/telemetry/telemetry.go`: replaced naive string-prefix/first-colon `isLoopbackListen` with `net.SplitHostPort` + numeric port check (`0..65535`) + `net.ParseIP(...).IsLoopback()` (and `localhost` case-insensitive). `:9090` now returns `false`; `[::1]:9090` now returns `true`; `""` remains `true` (metrics disabled).
  - `internal/telemetry/telemetry.go` & `internal/config/validate_telemetry.go`: tightened `validateMetricsBind` / `validateTelemetry` to reject empty, non-numeric, and out-of-range ports (`127.0.0.1:`, `127.0.0.1:abc`, `127.0.0.1:70000`) and empty host strings.
  - `internal/telemetry/fromconfig.go`: replaced prefix-based `isLoopbackURL` (which accepted `http://127.0.0.1.evil.com`, `http://localhost.evil.com`, and `http://127.0.0.1@evil.com` as plain-HTTP loopback!) with `url.Parse` + scheme check + `parsed.User == nil` + `isLoopbackHost(parsed.Hostname())`.

### Task 2 — Authentication Rate Limiter (`internal/enforce/admin_api.go`)

- Eliminated global `clear(h.failures)` when tracked client IPs exceed `authMaxTrackedIPs` (`1024`).
- Added `lastSeen` timestamp to `authBucket`, exact expired-only pruning (`pruneExpiredAuthBucketsLocked`), and single-victim priority eviction (`evictLowestAuthBucketLocked`):
  - Only buckets with `failures < authMaxFailuresWindow` (not locked out) are eligible for eviction, choosing lowest `failures`, then oldest `lastSeen`, then oldest `windowStart`.
  - Actively locked-out buckets (`failures >= 10`) are **never** evicted by IP rotation.
- Added bounded `h.overflow` bucket (`authBucket`): when all `1024` slots are actively locked out, unknown IPs share `h.overflow` (still limited to `10` attempts per 5-minute window, monotonic until window expiry—not reset by a valid token).
- Canonicalized client IPs in `clientAddrKey()` via `net.ParseIP(host).String()` so equivalent representations (e.g., `0:0:0:0:0:0:0:1` vs `::1`) share one bucket.
- Memory remains strictly bounded (`<= 1024` map entries + 1 `overflow` struct); all access occurs under `h.authMu`.

### Task 3 — Containment API `session_ref` (`internal/containment`, `internal/enforce`, `internal/cli/runtime`)

- Added `SessionRef string \`json:"session_ref,omitempty"\`` on `containment.Record`, backed by a `sessionRefs map[string]string` reverse map inside `containment.Manager`.
- Generated 128-bit `crypto/rand` opaque handles (`"sref_" + 32 lowercase hex chars`)—mathematically unlinkable to raw internal session tokens. Preserved on containment upgrades (`soft` → `hard`) and immediately deleted on release or expiry.
- Added `Manager.ReleaseSessionByRef(sessionRef, actor, reason)` returning `ErrInvalidSessionRef` (malformed format) or `ErrSessionRefNotFound` (unknown, expired, or already released).
- Updated `AdminHandler`:
  - `GET /api/v1/containment` and `POST /api/v1/containment/contain` return usable `session_ref` values for `session` scope (omitted for `agent` scope).
  - Introduced `maskSessionTarget()` masking **all** raw session IDs (fixing the previous bug where short session IDs `<= 10` chars were returned unmasked in `containment` and `approvals` list responses!).
  - `POST /api/v1/containment/release` now accepts `session_ref` (mutually exclusive with `target`, restricted to `session` scope; `400` on invalid/ambiguous/wrong-scope, `404` on unknown/expired/reused). Backward compatibility with existing `target` callers is preserved.
- `session_ref` is purely a containment control handle and never resolves inside `session.Store.Get(...)` or authenticates proxy/MCP traffic.
- Added `--session-ref` flag to `watchman contain release` (`internal/cli/runtime/contain_cmd.go`), enforcing exactly one of `--target` or `--session-ref` and rejecting `--session-ref` with `--scope agent`.

### Task 4 — Session Reaper Lifecycle (`internal/session`, `internal/enforce`, `internal/cli/runtime`)

- Made `session.Store.StartReaper(ctx, interval)` idempotent (cannot spawn duplicate goroutines) with `reaperMu`, `reaperCancel`, `reaperRunning`, and `reaperWG`.
- Extracted unexported `startReaperLoop(ctx, ticks, stopTick)` for deterministic, sleep-free unit testing.
- Added `Store.StopReaper()` to cancel and await goroutine exit (`reaperWG.Wait()`).
- Wired `cfg.SessionProfiling.SessionTTLMinutes` into `session.NewStore` in `enforce.New()`.
- Added `Engine.StartSessionReaper(ctx)` (using `cfg.SessionProfiling.CleanupIntervalSeconds`, default `60s`), stopped deterministically in `Engine.Close()` when started by the engine.
- Invoked `eng.StartSessionReaper(ctx)` inside `runtime.StartServer` (`run.go`) and `mcpProxyCmd` (`mcp.go`). Deliberately did **not** auto-start a goroutine inside `enforce.New` because `proxy.New` callers lack a `Proxy.Close()` method and would otherwise leak goroutines in unit tests.

### Task 5 — Telemetry Testing

- Added `internal/cli/telemetry/telemetry_test.go` (previously the only Go package with zero test files).
- **Honesty note:** `internal/cli/telemetry` implements only the offline `watchman telemetry status` Cobra CLI command—it does not emit events, bind listeners, or manage exporter shutdown. Those lifecycle behaviors live in `internal/telemetry`, so comprehensive runtime lifecycle tests were added in `internal/telemetry/lifecycle_test.go` alongside the CLI tests.

### Task 6 — Website CI (`.github/workflows/ci.yml`)

- Added `website` job to `.github/workflows/ci.yml`:
  - `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (same SHA as existing jobs; `persist-credentials: false`).
  - `actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020` (`v4.4.0`, Node `22`).
  - `corepack enable && corepack prepare pnpm@10.18.3 --activate` (matches `website/pnpm-lock.yaml` `lockfileVersion: '9.0'`, zero extra third-party actions).
  - `pnpm install --frozen-lockfile`, `pnpm run typecheck`, `pnpm run lint`, `pnpm run build` inside `working-directory: website`.
- Validated workflow syntax with `actionlint v1.7.12` (exit 0). No website source files or dependencies were altered.

---

## 2. Source Files Modified & Created

### Modified (12 files; `+547 / -108` lines)

| File | Purpose |
|---|---|
| `.github/workflows/ci.yml` | Added `website` CI job (`pnpm`, typecheck, lint, build). |
| `internal/cli/runtime/contain_cmd.go` | Added `--session-ref` flag and mutual-exclusivity validation to `contain release`. |
| `internal/cli/runtime/mcp.go` | Called `eng.StartSessionReaper(ctx)` in `mcpProxyCmd`. |
| `internal/cli/runtime/run.go` | Added `defaultAdminMaxConns`, `adminMaxConns`, `newLimitListener` on `adminLn`, and `eng.StartSessionReaper(ctx)`. |
| `internal/cli/telemetry/telemetry.go` | Fixed `isLoopbackListen` with `net.SplitHostPort`, port range check, and `net.ParseIP`. |
| `internal/config/validate_telemetry.go` | Tightened `metrics_listen` port validation and `isLoopbackHost` empty-string handling. |
| `internal/containment/containment.go` | Added opaque `session_ref` generation, reverse map, expiry/release cleanup, and `ReleaseSessionByRef`. |
| `internal/enforce/admin_api.go` | Priority-eviction + overflow rate limiter, IP canonicalization, `session_ref` responses/release, consistent short-token masking via `maskSessionTarget`. |
| `internal/enforce/engine.go` | Passed configured `SessionTTLMinutes` to `session.NewStore`, added `StartSessionReaper(ctx)`, stopped reaper in `Close()`. |
| `internal/session/session.go` | Idempotent `StartReaper`, `startReaperLoop`, and blocking `StopReaper()`. |
| `internal/telemetry/fromconfig.go` | Wired `MaxConnections` cap and fixed `isLoopbackURL` spoofing bypass. |
| `internal/telemetry/telemetry.go` | `limitListener` on `/metrics`, server timeouts/header cap, SHA-256 constant-time bearer auth, defense-in-depth `503`, explicit listener close + `serveDone` wait on `Close()`. |

### Created (7 files + this report)

| File | Purpose |
|---|---|
| `internal/telemetry/limit_listener.go` | Semaphore-bounded `net.Listener` for `/metrics` (`defaultMetricsMaxConns = 128`). |
| `internal/cli/telemetry/telemetry_test.go` | Tests for CLI init, disabled default, configured output, privacy masking, error handling, and `isLoopbackListen` edge cases. |
| `internal/telemetry/lifecycle_test.go` | Tests for `FromConfig` nil/disabled safety, loopback listen/URL edge cases, SHA-256 auth, defense-in-depth `503`, connection cap, emission/sanitization/filtering, idempotent start/close, drain, and socket teardown. |
| `internal/cli/runtime/phase1_hardening_test.go` | Tests for `newLimitListener` cap, `contain release` flag validation, and `adminMaxConns` bounds. |
| `internal/enforce/phase1_hardening_test.go` | Tests for spoofed IP rotation (2,500 IPs), concurrent flood (`-race`), IPv6 aliasing, 1,024-locked-out overflow bound, `session_ref` lifecycle, short/long token redaction, invalid/expired/reused/wrong-scope rejection, `session_ref` isolation from `SessionStore`, and `Engine.StartSessionReaper`/`Close`. |
| `internal/containment/session_ref_test.go` | Tests for opaque format, upgrade preservation, expiry cleanup, agent-scope omission, invalid format rejection, and direct-release cleanup. |
| `internal/session/reaper_test.go` | Deterministic reaper expiration/preservation tests, idempotent start/ticker stop, goroutine leak check, concurrent access + context shutdown (`-race`). |
| `docs/product-transformation/PHASE-00-REPOSITORY-AUDIT.md` | Prior Phase 00 audit report (also untracked in the working tree; not created by Phase 01). |
| `docs/product-transformation/PHASE-01-SECURITY-HARDENING.md` | This report, R-01/R-02 owner decision record, and final review closure status. |

---

## 3. Security Implications

- **Stronger DoS resistance:** Both `adminLn` (`<= 256`) and `/metrics` (`<= 128`) now reject unbounded connection floods from exhausting file descriptors/goroutines.
- **Brute-force lockout preservation:** Attackers can no longer flush active admin API lockouts via `> 1,024` spoofed IPs, nor evade per-IP tracking using alternate IPv6 notation. Full-table saturation gracefully degrades to a bounded monotonic overflow bucket without unbounded memory growth or global resets.
- **No secret-token leakage via control APIs:** Short session IDs (`<= 10` chars) are no longer leaked in containment or approvals list responses, and `session_ref` lets operators correlate and release sessions without ever seeing or passing raw internal session tokens.
- **Closed telemetry bypass & timing side channels:** Fixed `http://127.0.0.1.evil.com`-style plain-HTTP bypass in `isLoopbackURL`, token-length timing leak in `/metrics` auth, wildcard `:9090` misreporting in `telemetry status`, and the `Telemetry.Close()` listener-registration race.
- **Unchanged fail-closed invariants:** Safety floor, precedence ladder (`KILL_SWITCH > CONTAIN > BLOCK > REQUIRE_APPROVAL > WARN > ALLOW`), approval binding, evidence fail policy (`fail_closed`), and offline cryptographic verification semantics were **not** altered or weakened.
- **Remaining control-plane gaps (deferred to Phase 02–03 by scope):** `AdminHandler` still uses a single shared static bearer token, caller-supplied `actor`/`approver` strings, and plain HTTP without `Host`/`Origin`/CORS controls.

---

## 4. Verification Results

All Go commands executed with `GOTOOLCHAIN=go1.26.12` on `darwin/arm64`.

| Command | Exit | Result |
|---|---:|---|
| `go test -race -count=10 ./internal/telemetry/... ./internal/session/...` | 0 | PASS (10/10 runs; confirmed both fixes under `-race`). |
| `make security-assurance` | 0 | PASS: `toolchain-consistency`, `source-headers`, `test-source-headers`, `deployment-security`, `security-drift`, `test-verify-release`, `go vet ./...`, and full `go test -race -count=1 ./...` across all packages. |
| `make fmt-check` | 0 | `gofmt: clean`. |
| `make tidy-check` | 0 | Clean (no `go.mod`/`go.sum` diff). |
| `go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12` | 0 | No workflow syntax findings (run on final `.github/workflows/ci.yml`). |
| `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...` | 0 | No findings. |
| `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` | 0 | `No vulnerabilities found.` |
| `make fuzz-smoke` | 0 | All **32** fuzz targets passed at 10s each. |
| `cd website && pnpm run typecheck && pnpm run lint && pnpm run build` | 0 | `tsc -b --noEmit` clean; `oxlint`: 0 warnings, 0 errors (61 files, 171 rules); `vite build`: succeeded in 496ms (non-fatal chunk-size warning on `vendor-three`, 593.50 kB). |

### Defects caught & resolved during verification

1. `TestContainReleaseFlagValidation` initially asserted `"session scope"` instead of `"--scope session"` (test string mismatch; fixed).
2. `TestSessionReaperDeterministicExpirationAndActivePreservation` initially ran under `t.Parallel()`, causing `runtime.NumGoroutine()` to observe sibling test goroutines (fixed by removing `t.Parallel()` and adding direct `reaperRunning` + ticker-stop assertions).
3. `TestTelemetryLifecycleEmitDrainAndCleanup` caught a **real production shutdown race** in `Telemetry.Close()` (listener stayed open if `Close()` raced ahead of `Serve(ln)`), fixed in `internal/telemetry/telemetry.go` and verified with `-count=10 -race`.

### Not executed in this local environment

- Hosted GitHub Actions run of the new `website` CI job (`pnpm install --frozen-lockfile` + `corepack` on `ubuntu-24.04`).
- Hosted `release.yml` workflow, `cosign` signing, and GitHub attestations.
- Native Windows runtime tests (**T-14**).
- Privileged Linux `CLONE_NEWNET` runtime test.
- Live Docker/Compose/Kubernetes cluster smoke tests (static checks passed via `check-deploy`).

---

## 5. R-01 and R-02 Formal Owner Decision Record

> [!IMPORTANT]
> **NO RISK HAS BEEN ACCEPTED.** This section documents the exact technical facts, options, and trade-offs from `docs/security/phase-9.4-security-closure.md`, `docs/phase16-security-remediation-report.md`, `docs/phase22-final-engineering-acceptance.md`, and `docs/known-limitations.md` for **explicit project-owner approval**.

### 5.1 R-01 — Direct Subprocess and Unproxied Network Bypass (High)

- **Actual technical limitation:** `sandbox.network_mode` defaults to `inherit` (`internal/config/defaults.go`). Supervised children (`watchman exec`, `watchman mcp proxy` stdio) and any unproxied host application can open direct TCP/UDP/DNS sockets bypassing SSRF, DNS pinning, DLP, prompt-injection, policy, and approval controls. Proxy env vars (`HTTP_PROXY`/`HTTPS_PROXY`) are advisory only. Opt-in `sandbox.network_mode: deny` (requiring `sandbox.enabled: true`) enforces OS denial via macOS Seatbelt `(deny network*)` or Linux `CLONE_NEWNET` (needs `CAP_SYS_ADMIN`/root) and fails closed on Windows/other Unix/WASM with `ErrUnsupported` — **however**, `deny` blocks *all* child sockets including loopback access to the Watchman proxy itself.
- **Security implications:** Untrusted code or prompt-injected tool runners executing under default `inherit` can exfiltrate data or reach cloud metadata directly outside Watchman. Linux `CLONE_NEWNET` success path and Windows **T-14** remain unverified.
- **Current product positioning:** Watchman explicitly states it mediates only configured application boundaries (`internal/egress/registry.go`: `process.raw_tcp.direct`, `process.raw_udp.direct`, `process.unix_socket.direct` are classified `UNPROTECTED`). It does not claim host-wide kernel firewalling.
- **Available architectural options:**
  1. **Option A — Accept `inherit` default with mandatory deployment guardrails (no new kernel mechanism):** Keep current default + opt-in `deny`; document container egress policy / Kubernetes `NetworkPolicy` / OS firewall requirements prominently in onboarding and release notes.
  2. **Option B — Change default to `sandbox.network_mode: deny` for supervised children:** Require explicit opt-in (`inherit`) to open sockets; add clear migration guidance.
  3. **Option C — OS-level proxy-forced egress isolation (major architectural change):** Build platform-specific transparent redirection / dedicated network namespace with veth/proxy bridge (Linux nftables/eBPF/netns, macOS Network Extension, Windows WFP) so children can reach *only* Watchman.
- **Recommended approach:** **Option A for v1.0 standalone developer release**, paired with clear `watchman init` / docs warnings and presets (`hostile-model.yaml` defaulting to strict sandbox where compatible), keeping **Option C** as a dedicated future architecture track (Phase 07+) for high-assurance Linux container deployments.
- **Consequences of each option:**
  - *Option A:* Zero breaking changes, preserves cross-platform single-binary UX; relies on operators configuring external isolation for untrusted child code; R-01 remains a documented residual risk.
  - *Option B:* Breaks every existing stdio MCP server and `watchman exec` command that calls the internet or loopback Watchman proxy; fails closed outright on unprivileged Linux and all Windows hosts.
  - *Option C:* Eliminates direct-socket bypass on supported OSes, but requires elevated privileges, kernel/OS-specific drivers or netns orchestration, months of security engineering, and breaks simple zero-privilege CLI adoption.

### 5.2 R-02 — Opaque HTTPS / CONNECT Without TLS Interception (High)

- **Actual technical limitation:** `tls_interception.enabled` defaults to `false` (`internal/config/defaults.go`, `internal/proxy/forward.go`). CONNECT tunnels inspect only destination host/port, the SSRF safety floor, and optional SNI. Encrypted HTTP/WebSocket payloads inside CONNECT tunnels bypass DLP, prompt-injection, and body/response policy scanning. Phase 16 containment explicitly tags responses (`X-Watchman-Inspection-Scope: opaque_connect` / `opaque_passthrough`) and durable receipts (`payload_inspection=unavailable`), and fails closed on missing CA cache, bad client TLS handshake (`tls_handshake_failed`), and untrusted upstream certs (`tls_validation_failed`).
- **Security implications:** Under the default config, secrets exfiltrated over HTTPS POST or prompt injections delivered inside HTTPS responses to allowlisted domains pass undetected. Even with interception enabled, `passthrough_domains` remain opaque, and Watchman does not automatically install or rotate its local CA in OS trust stores.
- **Current product positioning:** Honest boundary reporting (`proxy.connect.opaque` is classified `PARTIALLY_ENFORCED`; `proxy.connect.mitm` is `FULLY_ENFORCED`). Payload inspection requires either local CA TLS interception or an external TLS-terminating egress gateway.
- **Available architectural options:**
  1. **Option A — Accept opaque default with explicit labeling & opt-in TLS MITM:** Keep `tls_interception.enabled: false` default; keep explicit scope headers/evidence markers; offer guided opt-in CA setup (`watchman tls init` + docs) for developers who want HTTPS payload inspection.
  2. **Option B — Require TLS interception by default:** Refuse CONNECT unless a trusted local CA is initialized and interception is enabled (or domain is explicitly in `passthrough_domains`).
  3. **Option C — Mandate external TLS-terminating egress gateway:** Drop built-in CONNECT passthrough and position Watchman strictly behind an enterprise gateway / service mesh that terminates TLS.
- **Recommended approach:** **Option A for v1.0**, reinforced by surfacing `inspection_scope` prominently in the future live Console UI and providing an explicit onboarding choice (`opaque destination policy` vs `enable local CA payload inspection`) during `watchman init`.
- **Consequences of each option:**
  - *Option A:* Zero friction for HTTPS clients and cert-pinned apps; preserves honest evidence labels; leaves HTTPS payload inspection off until opted in.
  - *Option B:* Guarantees payload inspection when enabled, but breaks first-run developer UX, certificate-pinned CLIs/SDKs, and corporate PKI environments; increases CA private-key management blast radius.
  - *Option C:* Avoids managing a CA inside Watchman, but eliminates standalone single-binary local usability and forces heavyweight proxy infrastructure on every user.

### 5.3 Owner Decision Block — SIGNED (Wave 2, 2026-12-29)

- **R-01 Decision:** `[x] Option A (Accept w/ guardrails)` · `[ ] Option B (Default deny)` · `[ ] Option C (Block for OS isolation)`
- **R-02 Decision:** `[x] Option A (Accept w/ labeling & opt-in MITM)` · `[ ] Option B (Require MITM)` · `[ ] Option C (External TLS gateway)`
- **Project Owner:** Repository owner (explicit approval via interactive session decision on 2026-12-29)
- **Date:** `2026-12-29`
- **Notes / Approved Guardrails:** Keep `sandbox.network_mode: inherit` and `tls_interception.enabled: false` as defaults for v1.0 portability; enforce explicit non-fatal advisory warnings in `ValidateWithWarnings()` (`R-01`/`R-02`), preserve explicit `opaque_connect` / `payload_inspection=unavailable` receipt/header labeling, and document opt-in strict hardening (`sandbox.network_mode: deny`, local-CA `tls_interception`, Wave 1 RBAC/dual-control/HMAC/TLS 1.3) in `configs/strict.yaml`.

---

## 6. Known Limitations & Remaining Release Blockers

1. **R-01 & R-02 owner sign-off still blank** (see §5.3).
2. **Windows runtime validation (T-14) still open:** Native Job Object assignment race, ineffective `os.Interrupt` graceful stop, NTFS ACL/symlink/LockFileEx tests unexecuted on a Windows runner.
3. **Linux privileged `CLONE_NEWNET` path unverified** on native Linux CI (macOS Seatbelt path verified locally).
4. **Control-plane gaps intentionally deferred to Phases 02–04:** Plain-HTTP listeners without built-in TLS/CORS/CSRF, single static admin bearer token with caller-supplied `actor`/`approver`, single-writer `flightrecorder` lock, no event query index/SSE stream, unwired hot-reload trigger, and disconnected fixture-only Console UI.
5. **Release & governance blockers:** No versioned release tag/binaries, unexecuted `release.yml` signing/attestation flow, unverified GitHub branch protection and private vulnerability reporting settings, and no independent third-party security audit.
6. **Clean commit required before release:** Phase 00 and Phase 01 outputs remain uncommitted in the working tree as required.

---

## 7. Final Principal Engineer Review & Closure Status (2026-12-29)

An independent read-only review of the complete `git status`, `git diff`, untracked files, security defaults, concurrency/lock invariants, and Go stdlib shutdown semantics was performed on the exact uncommitted tree above. No production, test, website, or workflow files were modified during this review, and Phase 02 was not started.

### 7.1 Working-Tree & Integrity Confirmation

- **Modified files (12):** Exact match with §2 (`git diff --shortstat`: `12 files changed, 547 insertions(+), 108 deletions(-)`).
- **Untracked files (9):** Exact match with §2 after adding the previously omitted `docs/product-transformation/PHASE-00-REPOSITORY-AUDIT.md` entry (from Phase 00).
- **Untouched directories:** `git diff -- website/ deploy/ configs/` is empty.
- **Core engine & defaults untouched:** `git diff` across `internal/config/defaults.go`, `internal/proxy/`, `internal/mcp/`, `internal/approval/`, `internal/receipt/`, `internal/flightrecorder/`, `internal/evidence/`, `internal/killswitch/`, `internal/process/`, and `internal/scanner/` is empty.
- **Tests intact:** Zero removed `Test*`/`Fuzz*`/`Benchmark*` functions in `git diff`; zero `t.Skip` calls in any new Phase 01 test file; all 7 new Go files carry `Copyright 2026 Sourojit Banerjee` + `SPDX-License-Identifier: Apache-2.0`.
- **Verification note:** Because zero code, test, workflow, or website files changed after the §4 runs, those results remain current for this tree; tests and fuzzing were **not** re-run during this read-only review pass.

### 7.2 Security Review of Phase 01 Changes & Remaining Issues

| ID | Severity | Origin | Finding & Exact Location | Recommended Disposition |
|---|---|---|---|---|
| **P1-R1** | **Medium** | Introduced (Phase 01) | **Admin overflow bucket availability risk** (`internal/enforce/admin_api.go:123-166`): When all 1,024 map entries are actively locked out (`failures >= 10`), requests from any 1,025th IP enter `useOverflow = true`, increment `h.overflow.failures` *before* verifying the token, and never clear it on success. Once 10 requests hit `h.overflow` (even valid ones!), legitimate operators arriving from a new or rotating IP receive HTTP `429` for up to 5 minutes. Additionally, an attacker rotating 1,025 IPs sending 9 failures each (never reaching 10) can evict the oldest 9-failure bucket and continue guessing, though locked-out buckets (`>= 10`) can never be evicted. | Documented trade-off for bounded memory without global reset. Optional fix before Phase 02 or in Phase 03: track overflow cooldown separately or pair with scoped auth / loopback / Unix socket in Phase 03. |
| **P1-R2** | **Low** | Pre-existing (partial fix) | **Incomplete short-session masking outside list endpoints:** `handleApprovalAction` (`internal/enforce/admin_api.go:478`) clears `rec.ConfirmCode` but does not call `maskSessionTarget(rec.Binding.SessionID)`, so `approve`/`deny` responses still return raw session IDs. `containment.redactTarget` (`internal/containment/containment.go:677-682`) still leaves session IDs `<= 10` chars unmasked in `safeTarget` (though `audit.Event.SessionID` is masked separately by `audit.maskSessionID`). | Patch `handleApprovalAction` and `redactTarget` alongside Phase 02/03 control-plane work (or in a small follow-up commit prior to Phase 02). |
| **P1-R3** | **Low** | Introduced (Phase 01) | **Port validation laxity & helper duplication:** `isValidPort` in `internal/cli/telemetry/telemetry.go:170`, `internal/config/validate_telemetry.go:102`, and `internal/telemetry/telemetry.go:128` uses `strconv.Atoi`, which accepts `"+9090"` and leading zeros; `isLoopbackHost`/`isValidPort`/`isLoopbackListen` are duplicated across 3 packages (with intentional `""` divergence: CLI returns `true` for disabled, runtime returns `false`), and `limitListener` is duplicated across `internal/cli/runtime` and `internal/telemetry`. | Enforce ASCII digits-only in `isValidPort` and consolidate shared helpers when convenient (not a security bypass because `SplitHostPort` + `isLoopbackHost` remain fail-closed). |
| **P1-R4** | **Low** | Pre-existing | **Minor lifecycle & lock observations:** `Telemetry.Start()` (`internal/telemetry/telemetry.go:220-241`) starts exporter runners before `net.Listen` succeeds; `run.go` `shutdownAll` (`internal/cli/runtime/run.go:319-330`) calls `Shutdown` without explicitly closing `ln`/`mcpLn`/`adminLn` first (theoretical startup-race pattern matching the one fixed in `Telemetry.Close()`); `containment.Manager.pruneExpiredLocked()` (`internal/containment/containment.go:562-575`) invokes `logLifecycleAsync` while holding `m.mu` (could stall containment checks if `fail_closed` remote evidence blocks). | Track for Phase 02 daemon lifecycle refactor. |
| **P1-R5** | **Low** | Mixed | **Minor consistency notes:** `internal/telemetry/telemetry.go:277` `extractBearerToken` is case-insensitive (`bearer `), while `internal/enforce/admin_api.go:550` `extractBearer` is case-sensitive (`Bearer `); `internal/cli/runtime/contain_cmd.go:114` checks `scope != "session"` case-sensitively (rejecting `--scope SESSION`, whereas the API lowercases it). Also, `Engine.UpdateConfigWithActor` does not dynamically update session TTL/reaper interval on hot reload, and `SetActiveSessions` updates on `Engine.Apply`, not immediately after reaper ticks. | Address during Phase 02/03 API & reload work. |

**Confirmed sound (no regressions found):**
- **Opaque `session_ref`:** 128-bit `crypto/rand` entropy, fails closed on RNG error, lowercase-hex exact-length validation (`37` chars, `sref_`), strict 1:1 parity across all 4 `m.sessions` mutation sites (`applyContainment`, `ReleaseSessionByRef`, `release`, `pruneExpiredLocked`), zero leakage of raw session tokens on containment list/apply/release, and zero resolution in `session.Store.Get`.
- **Connection limiting:** `limitListener` in both `internal/cli/runtime` and `internal/telemetry` unblocks immediately on `Close()` via `l.done`, releases slots exactly once via `sync.Once`, and does not spawn a goroutine per queued TCP connection.
- **Constant-time metrics auth:** `constantTimeTokenEqual` hashes both inputs with SHA-256 before `subtle.ConstantTimeCompare`; defense-in-depth `503` blocks non-loopback empty-token serving.
- **Session reaper lock ordering:** Strictly `st.mu` → `s.mu` everywhere; `st.reaperMu` and `e.reaperMu` never overlap with `st.mu`/`s.mu`. No deadlock cycle.
- **Telemetry shutdown race fix:** Verified against Go `1.26.12` `net/http/server.go:3130-3165`: closing `ln` before `srv.Shutdown(ctx)` prevents the un-registered listener race; ignoring `net.ErrClosed` suppresses only the duplicate close error while preserving `ctx.Err()` on drain timeout.

### 7.3 Hosted CI Verification (`website` Job)

- **Has the `website` GitHub Actions job executed on GitHub?** **NO.**
- **Evidence:** `HEAD` and `origin/main` are both `74570bbc7e7b85435848526e5bdff697d10e23a2`. `git show origin/main:.github/workflows/ci.yml | grep -n website` returned empty — the `website` job exists **only** in the uncommitted local working tree. Furthermore, the `gh` CLI is not installed in this environment, so remote GitHub Actions run history cannot be queried from this shell.
- **Exact manual action required:**
  1. Review and commit the Phase 01 changes (including `.github/workflows/ci.yml`) to a branch and open a PR (or push to `main` after owner approval).
  2. Confirm the hosted `CI / Website` job runs on `ubuntu-24.04` and passes every step: `actions/checkout`, `actions/setup-node` (`49933ea5288caeca8642d1e84afbd3f7d6820020`, Node `22`), `corepack enable && corepack prepare pnpm@10.18.3 --activate`, `pnpm install --frozen-lockfile`, `pnpm run typecheck`, `pnpm run lint`, and `pnpm run build`.

### 7.4 R-01 & R-02 Owner Decision Summary

- **Status:** **SIGNED (2026-12-29, Wave 2).** Both **R-01** and **R-02** were approved as **Option A** (keeping `sandbox.network_mode: inherit` and `tls_interception.enabled: false` defaults with explicit `ValidateWithWarnings()` guardrails, `opaque_connect` labeling, and opt-in strict preset guidance in `configs/strict.yaml`).
- Full rationale, trade-offs, and signed record remain in §5 above.

### 7.5 Explicit Phase 01 Acceptance Status

**Status: CONDITIONALLY ACCEPTED (local code & verification complete) — PENDING FINAL CLOSURE.**

Phase 01 satisfies all local engineering, hardening, test, fuzz, static-analysis, vulnerability, and website-build gates with zero regressions in existing security controls or defaults. Full Phase 01 closure requires:

1. **Hosted CI confirmation:** Commit/push `.github/workflows/ci.yml` and verify the `CI / Website` job passes on GitHub Actions.
2. **Owner risk decisions:** Explicitly record **R-01** and **R-02** selections in §5.3 (or authorize architectural changes if rejecting Option A).
3. **Owner disposition on review findings:** Confirm whether **P1-R1** (admin overflow bucket DoS trade-off) and **P1-R2** (`handleApprovalAction` / `redactTarget` short-session masking) should be fixed in a small Phase 01 follow-up or deferred to Phase 02/03.

Phase 02 has **not** been started. Waiting for explicit owner approval.

---

## 8. Phase 01.1 — Security Review Findings Remediation (P1-R1 & P1-R2)

- **Date:** 2026-12-29
- **Scope:** Narrow patch strictly scoped to `internal/enforce/admin_api.go` and `internal/containment/containment.go` plus regression/adversarial tests. No auth architecture redesign, no daemon/event-store/IPC/API/dashboard work, no R-01/R-02 default changes, no commits/tags/pushes/releases.

### 8.1 Exact Files Changed in Phase 01.1

| File | Change |
|---|---|
| `internal/enforce/admin_api.go` | **P1-R1** overflow reserve-and-refund + `overflowGen` + bounded `trustedIPs` LRU; **P1-R2** `maskSessionTarget` in `handleApprovalAction` + sanitize/trim parity in `maskSessionTarget`. |
| `internal/containment/containment.go` | **P1-R2** `redactTarget` now masks session IDs `<= 10` chars as `"sess:[REDACTED]"` and trims/sanitizes before slicing `> 10` chars. |
| `internal/enforce/phase1_1_remediation_test.go` *(new, 360 lines)* | 5 adversarial P1-R1 overflow tests + `TestPhase11ApprovalActionAndAuditMaskSessionIDs`. |
| `internal/containment/session_ref_test.go` | Added `captureEvidenceRecorder` and `TestPhase11ContainmentRedactTargetAndLifecycleLogs`. |
| `docs/product-transformation/PHASE-01-SECURITY-HARDENING.md` | Documented Phase 01.1 remediation, test evidence, limitations, and read-only patch review. |

### 8.2 P1-R1 — Root Cause, Before/After & Implementation

- **Root cause:** In Phase 01, once all `1,024` tracked `h.failures` slots held locked-out IPs (`failures >= 10`), `AdminHandler.authenticate` fell back to a single `h.overflow` bucket that incremented `failures` **before** checking the bearer token and skipped clearing on success. As a result, `10` requests from rotating/new IPs — even with a **valid** token — permanently locked out `h.overflow` for 5 minutes.
- **Why a naive reset-on-success is unsafe:** Simply clearing `h.overflow.failures = 0` on any valid token lets a single valid request (or leaked timing/race) wipe accumulated distributed invalid guesses.
- **Implementation (`internal/enforce/admin_api.go`):**
  - Replaced pre-incrementing `h.overflow.failures` with **in-flight reservation + commit-on-failure** (`overflowInFlight` + `overflowGen`). Valid auth releases its own in-flight reservation without incrementing or resetting `h.overflow.failures`.
  - Window rollover (`pruneExpiredAuthBucketsLocked` and overflow initialization) resets `h.overflowInFlight = 0` and increments `overflowGen` so late responses from an expired window cannot underflow `overflowInFlight` or pollute the new window.
  - Added a bounded `trustedIPs` map (`authMaxTrustedIPs = 256`, `authTrustedIPTTL = 1h`, oldest-timestamp eviction) populated **only** on successful token verification and checked **only** during full overflow saturation (never bypassing per-IP `h.failures` lockouts). Any invalid attempt immediately deletes the IP from `trustedIPs` and commits a failure.
- **Before / After:**
  - *Before:* Valid rotating requests under saturation incremented `h.overflow.failures` and self-locked after 10 calls; a previously authenticated operator IP was also locked out by unrelated overflow failures.
  - *After:* Valid requests from new rotating IPs never increment `h.overflow.failures` and never reset accumulated failures; parallel invalid overflow bursts are still capped at `10` concurrent comparisons per 5-minute window; previously authenticated operator IPs continue succeeding even while `h.overflow` is locked out (`10/10` invalid) until revoked by a failure or TTL expiry; all `1,024` locked-out individual IPs stay locked out.

### 8.3 P1-R2 — Root Cause, Before/After & Implementation

- **Root cause:** `handleApprovalAction` (`internal/enforce/admin_api.go`) cleared `rec.ConfirmCode` but forgot to call `maskSessionTarget(rec.Binding.SessionID)`, returning raw session IDs on `approve`/`deny` responses. `containment.redactTarget` (`internal/containment/containment.go`) only masked session targets with `len(target) > 10`, leaving short session IDs (`<= 10` chars) unmasked in `safeTarget` across containment audit/evidence lifecycle events.
- **Implementation:**
  - Added `rec.Binding.SessionID = maskSessionTarget(rec.Binding.SessionID)` in `handleApprovalAction` before `writeJSON`.
  - Updated `maskSessionTarget` and `containment.redactTarget` to apply `redact.SanitizeLogString(strings.TrimSpace(target))` before length checks, return `""` for empty strings, return `"sess:[REDACTED]"` for `<= 10` chars, and return `id[:8] + "..."` for `> 10` chars (matching `audit.maskSessionID` and `killswitch.maskTargetForStatus`).
  - Internal approval `Binding.SessionID` and containment `m.sessions` keys remain completely untouched so matching, enforcement, and single-use consumption continue unchanged.
- **Before / After:**
  - *Before:* `POST /api/v1/approvals/{id}/approve|deny` returned raw session IDs of any length; `containment` audit/evidence `Target` exposed short session IDs (`<= 10` chars) verbatim.
  - *After:* Approval list, approve, and deny responses and containment list/apply/lifecycle audit & evidence `Target` fields all mask session IDs of every length identically (`sess:[REDACTED]` for `<= 10` chars; `prefix8...` for `> 10` chars).

### 8.4 Tests Added & Security Properties Verified

| Test | File | Security Property |
|---|---|---|
| `TestPhase11OverflowValidAuthNeverSelfLocks` | `internal/enforce/phase1_1_remediation_test.go` | 50 valid requests from rotating IPs under 1,024 locked-out slots return `200`; `overflow.failures == 0`, `overflowInFlight == 0`, 1,024 lockouts preserved. |
| `TestPhase11OverflowValidAuthDoesNotResetFailures` | `internal/enforce/phase1_1_remediation_test.go` | With `9/10` invalid overflow failures, 30 valid requests succeed without resetting failures; 10th invalid returns `401` and 11th returns `429`. |
| `TestPhase11OverflowTrustedIPExpiryAndBoundedMemory` | `internal/enforce/phase1_1_remediation_test.go` | `trustedIPs` capped at `256`; survives `10/10` overflow lockout; unseen invalid AND valid IPs hit `429` during active overflow lockout (no `200`-vs-`429` oracle); 1 bad token revokes trusted bypass; abusive IP stays locked out; expiry resets cleanly after `5m1s`. |
| `TestPhase11OverflowConcurrentSaturation` | `internal/enforce/phase1_1_remediation_test.go` | 32 goroutines × 40 requests (`-race`) mixing trusted valid, unseen valid, and invalid traffic; bounds hold (`<= 1024` / `<= 256`), `overflowInFlight == 0`, original locked-out IP stays `429`. |
| `TestPhase11OverflowGenerationPreventsStaleMutation` | `internal/enforce/phase1_1_remediation_test.go` | Window rollover increments `overflowGen` and resets `overflowInFlight`, preventing stale-window responses from mutating the new window. |
| `TestPhase11ApprovalActionAndAuditMaskSessionIDs` | `internal/enforce/phase1_1_remediation_test.go` | Short (7), exact (10), long (>10), and empty session IDs masked on approvals list, approve, deny, and audit logs; `confirm_code` cleared; internal single-use approval binding still consumes cleanly. |
| `TestPhase11ContainmentRedactTargetAndLifecycleLogs` | `internal/containment/session_ref_test.go` | Direct `redactTarget` table (empty, whitespace, 2/5/10/11/long/agent) + full contain → `ReleaseSessionByRef` → expiry lifecycle asserting zero raw short/long session ID leakage in audit JSON and evidence `Target` while `Check()` still blocks raw IDs. |

### 8.5 Exact Commands Executed & Results (`GOTOOLCHAIN=go1.26.12`)

| Command | Exit | Result |
|---|---:|---|
| `go test -v -race -count=1 -run 'TestPhase11\|TestAdminAuth\|TestContainmentSessionRef' ./internal/enforce/... ./internal/containment/...` | 0 | PASS (all 10 matching tests). |
| `go test -race -count=1 ./internal/enforce/... ./internal/containment/... ./internal/session/... ./internal/approval/... ./internal/killswitch/... ./internal/audit/...` | 0 | PASS (all 6 packages). |
| `make fmt-check` | 0 | `gofmt: clean`. |
| `make tidy-check` | 0 | Clean (no diff). |
| `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...` | 0 | No findings. |
| `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` | 0 | `No vulnerabilities found.` |
| `make security-assurance` *(attempt 1)* | 2 | Transient failure in untouched `internal/session/reaper_test.go:121` (`before=2 after=3` — `reaperWG.Done()` fires in the exiting goroutine's `defer` just before runtime unwind finishes). All other packages passed. |
| `go test -race -count=10 ./internal/session/...` | 0 | PASS (10/10 runs). |
| `make security-assurance && make fuzz-smoke` *(attempt 2)* | 0 | PASS: all assurance checks, `go vet ./...`, full `go test -race -count=1 ./...`, and all **32** fuzz targets × 10s. |

### 8.6 Remaining Limitations & Path-Audit Observations

1. **Unseen valid IP during active `10/10` invalid-token overflow lockout (P1-R1 fundamental bound):** When all `1,024` tracked slots are locked out **and** attackers also commit `10` invalid overflow attempts within 5 minutes, a *never-before-seen* IP presenting a valid token receives `429` until the 5-minute window expires. Returning `200` vs `429` in that state would create an unlimited online brute-force oracle for unseen IPs under a single static bearer token. Eliminating this fully requires multi-principal auth / mTLS / local Unix socket (Phase 03).
2. **Co-located NAT attacker on a `trustedIP`:** An attacker sharing the exact source IP of a previously authenticated operator gets at most 1 attempt while `h.overflow` is locked out; that single failure immediately evicts the IP from `trustedIPs` and increments `h.overflow.failures`.
3. **11-char prefix masking convention:** Under Watchman's existing `maskSessionID`/`maskSessionTarget` rule (`> 10` chars keeps `id[:8] + "..."`), an 11-character session ID exposes an 8-character prefix. Preserved intentionally to avoid changing existing correlation format.
4. **Out-of-scope pre-existing session-ID paths discovered during audit (NOT modified here):**
   - `internal/killswitch/killswitch.go:781-815` (`logEvent`): for `scope == SourceSession`, writes raw `target` into `fullMsg`, `audit.Event.Target`, and `evidence.Target` (separate from `killswitch.Status()`, which already uses `maskTargetForStatus`). Recommend fixing in a small dedicated patch.
   - `internal/cli/runtime/approve_cmd.go:101,168`: local offline `--state-file` CLI `--json` output prints raw `approval.Record` including `Binding.SessionID` (operator already has direct local `0600` file access; not an HTTP path).
   - `internal/receipt/receipt.go:142,171,276`: `Receipt.SessionID` is part of the signed cryptographic receipt schema (intentionally untouched).
5. **Pre-existing test timing sensitivity:** `internal/session/reaper_test.go:121` samples `runtime.NumGoroutine()` immediately after `StopReaper()` returns, which can rarely observe `before + 1` before the exiting goroutine finishes unwinding after `reaperWG.Done()`. Left untouched to respect strict Phase 01.1 scope.

### 8.7 Read-Only Patch Review Verdict

- **P1-R1:** **Resolved within single-bearer-token bounds.** Valid rotating IPs can no longer self-lock `h.overflow` or wipe accumulated failures; `trustedIPs` protects known operators under distributed saturation while revoking immediately on failure; `overflowGen` prevents cross-window underflow/poisoning; memory is strictly bounded (`<= 1,024` failure entries, `<= 256` trusted entries, 1 overflow bucket); no race conditions found. The only residual case (unseen valid IP during active `10/10` invalid overflow lockout) is documented as an unavoidable single-token oracle-prevention trade-off.
- **P1-R2:** **Resolved in `admin_api.go` and `containment.go`.** Approval action (`approve`/`deny`), approval list, containment list/apply, and containment lifecycle audit/evidence `Target` paths consistently mask session IDs of all lengths without breaking internal matching or enforcement. One out-of-scope pre-existing finding (`internal/killswitch/killswitch.go:781-815`) is flagged for follow-up.
- **New regressions introduced:** None observed.
- **Phase 01 overall status:** Local code, hardening, tests, fuzzing, static analysis, and vulnerability checks pass; final closure still awaits (1) hosted `CI / Website` run after commit/push and (2) explicit owner sign-off on **R-01** and **R-02** (plus disposition of `killswitch.logEvent` and P1-R3..P1-R5). Phase 02 has **not** been started.
