# WatchmanAI — Comprehensive Website & Application Security Audit

**Date:** 2026-12-29  
**Scope:** Authorized local repository assessment of WatchmanAI (Go engine, CLI, proxies, admin/metrics HTTP APIs, static website, deployment manifests, CI/CD workflows, and supply-chain scripts).  
**Baseline:** Uncommitted Phase 00 / Phase 01 / Phase 01.1 working tree on top of `HEAD` `74570bbc7e7b85435848526e5bdff697d10e23a2`.  
**Disclaimer:** This report is an engineering security audit and targeted remediation pass executed locally against source code and disposable tests. It is **not** an independent third-party penetration test or security certification.

---

## 1. Executive Summary

WatchmanAI's core Go security engine (`internal/scanner`, `internal/proxy`, `internal/mcp`, `internal/protocol`, `internal/containment`, `internal/approval`, `internal/enforce`, `internal/killswitch`) enforces strong deterministic controls: SSRF literal/DNS-rebinding pinning via `net.Dialer.Control`, strict HTTP framing checks, SHA-256 constant-time bearer auth on `/metrics`, bounded auth-limiter LRU/overflow handling (Phase 01.1), opaque `sref_` containment references, and a static React/Vite website with zero backend API coupling, zero sourcemaps, zero secrets in built bundles, and zero `pnpm audit` advisories.

This audit uncovered and **remediated five concrete defects** across Go runtime components (three Medium, two Low defense-in-depth):

1. **SEC-01 (Medium) — Raw session-ID leakage in kill-switch audit & evidence logs** (`internal/killswitch/killswitch.go`): `Controller.logEvent` wrote raw `target` unmasked into `fullMsg`, `audit.Event.Target`, and `evidence.Target` for `SourceSession`, bypassing `maskTargetForStatus`. **Fixed + regression test added.**
2. **SEC-02 (Medium) — Ignored persistence errors & partial-state mutation on approval failure** (`internal/approval/approval.go`): `EvaluateAndConsume`, `Grant`, `Deny`, `Get`, and `List` discarded `loadFromDiskLocked()` errors (silently falling back to stale in-memory state if the state file became corrupted, unreadable, or symlinked); `EvaluateAndConsume`, `Grant`, and `Deny` mutated record fields before `saveToDiskLocked()` without rollback; `Deny` permitted overwriting `StatusDenied` / `StatusExpired` records. **Fixed + regression test added.**
3. **SEC-03 (Medium) — Regex-based SVG sanitization bypasses in Browser Shield** (`internal/shield/shield.go`): `rewriteSVG` used regexes that missed `<svg/onload=alert(1)>`, entity-/tab-obfuscated `javascript:`/`vbscript:`/`data:` URIs on `href`/`xlink:href`/`src`, self-closing `<foreignObject/>`, unclosed `<script>`, `<iframe>`/`<object>`/`<embed>`/`<style>`/`<handler>`, and `<animate>`/`<set>` targeting `on*` or URI attributes. Replaced with `golang.org/x/net/html` fragment parsing + fail-closed element/attribute/URI allow-free stripping. **Fixed + 6 adversarial regression tests added.**
4. **SEC-04 (Low, Defense-in-Depth) — Missing defensive HTTP headers on Admin API JSON responses** (`internal/enforce/admin_api.go`): added `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY` to `writeJSON`. **Fixed.**
5. **SEC-05 (Low, Defense-in-Depth) — Missing `Cache-Control: no-store` on `/metrics`** (`internal/telemetry/telemetry.go`). **Fixed.**

**Release blockers remain open** (architectural / owner-decision / external verification items not silently changed): **R-01** (`sandbox.network_mode: inherit` default), **R-02** (`tls_interception.enabled: false` default), single static shared bearer token with caller-supplied `actor`/`approver` and no TLS on admin/proxy listeners, unauthenticated proxy listeners on non-loopback binds (warning only), missing website deployment security headers (`CSP`, `Referrer-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `HSTS`), uncommitted `website` CI job not yet executed on GitHub, native Windows runtime test (`T-14`) and privileged Linux `CLONE_NEWNET` unverified here, and absence of independent penetration testing / fuzz-smoke re-run on the latest 5-file patch.

---

## 2. Architecture and Attack-Surface Inventory

| Component | Entrypoints / Files | Exposure & Notes |
|---|---|---|
| Public website & simulated console | `website/` (`vite build` -> static `website/dist/`) | Static SPA only. Zero backend API calls, zero auth, zero uploads, zero billing, zero cookies/`localStorage`/`sessionStorage`, `sourcemap: false`. |
| Admin HTTP API | `internal/enforce/admin_api.go`, `internal/cli/runtime/run.go` | Plain HTTP; single static bearer token; connection-capped (`defaultAdminMaxConns = 256`); caller-supplied `actor`/`approver`. |
| Telemetry `/metrics` | `internal/telemetry/telemetry.go`, `fromconfig.go`, `internal/cli/telemetry/telemetry.go` | Plain HTTP; connection-capped (`128`); SHA-256 constant-time bearer auth; non-loopback empty-token guard (`503`); `isLoopbackListen` & `isLoopbackURL` hardened in Phase 01. |
| Fetch Proxy | `internal/proxy/pipeline.go`, `dialer.go`, `sse_stream.go` | HTTP mediation, Browser Shield HTML/SVG sanitization, media policy, SSRF + DNS-rebinding pinned dialer (`net.Dialer.Control`), SSE rolling-window inspection. |
| Forward HTTP + CONNECT / TLS MITM | `internal/proxy/forward.go`, `sni.go`, `pipeline.go` | SNI vs CONNECT target host verification; opaque CONNECT unless `tls_interception.enabled: true` (R-02). |
| WebSocket Proxy | `internal/proxy/websocket.go` | Text-frame DLP/prompt-injection inspection, binary frame gating, compression stripping (`permessage-deflate`), idle/max-conn timeouts, origin handling. |
| MCP & A2A Proxy | `internal/mcp/proxy_http.go`, `inspect.go`, `a2a.go`, `tools/tools.go` | JSON-RPC framing, `Origin`/`Host` validation, duplicate `Mcp-Session-Id` rejection, tool-poisoning & persistent SHA-256 drift baseline, A2A Agent Card drift. |
| Scanners & Decoders | `internal/scanner/url.go`, `decode.go`, `core.go` | 16-stage URL pipeline, bounded multi-view BFS decoder (`maxDecodeCandidates=4096`, `maxDecodeTotalBytes=8 MiB`), DLP + entropy + prompt-injection checks. |
| File-backed State Stores | `internal/approval/approval.go`, `internal/mcp/tools/tools.go`, `internal/rules/`, `internal/evidence/remote/queue.go` | No SQL/NoSQL database; state persisted with `securefile` (symlink rejection, permission checks, size bounds) + `atomicfile.Write`. |
| Process Supervision | `internal/process/supervisor_linux.go`, `supervisor_windows.go` | Linux self-exec pre-exec `rlimit` helper + handshake pipe; Windows `CREATE_SUSPENDED` + Job Object + `NtResumeProcess`. |
| CI/CD & Containers | `.github/workflows/ci.yml`, `release.yml`, `fuzz-scheduled.yml`, `deploy/docker/`, `deploy/kubernetes/` | Pinned Go `1.26.12`, action SHAs, `scripts/check-deployment-security.sh`, `scripts/verify-release.sh`. |

---

## 3. Threat Model and Trust Boundaries

1. **Untrusted remote origins / tool servers / webpages -> Go proxy/MCP boundary:** Assumed malicious (SSRF, DNS rebinding, prompt injection, poisoned tool schemas, malicious SVG/HTML, oversized/compressed payloads, malformed HTTP/JSON-RPC). Enforced exclusively by deterministic Go code — never an LLM.
2. **Agent process -> Watchman sandbox boundary:** When `sandbox.network_mode: inherit` (R-01 default), child processes retain direct socket egress bypassing Watchman proxies.
3. **Operator/caller -> Admin API & `/metrics`:** Protected by a single shared static bearer token over plain HTTP (unless wrapped externally in mTLS/reverse proxy). No per-user RBAC or multi-tenant principal isolation exists.
4. **Local disk state -> Runtime control plane:** Approval records, tool baselines, and rule bundles rely on `securefile` symlink/perm/size checks and atomic writes.
5. **Static website -> Browser:** Pure client-side static bundle; cannot enforce security and does not hold credentials or connect to the Go engine.

---

## 4. Mandatory 14 Attack Categories

| # | Attack Category | Classification | Findings & Notes |
|---|---|---|---|
| 01 | Direct administrative route access (`/admin`, `/dashboard/admin`, `/api/admin`) | Applicable (Admin API) — Partially Secure / Structural Gap | No web app `/admin` route exists (static SPA only). Watchman's Go Admin API requires bearer auth server-side, with connection caps and constant-time comparison on `/metrics`. However, it uses a single shared static token (no user roles/RBAC) and plain HTTP. |
| 02 | IDOR & URL manipulation | Applicable (Single-Tenant) — Partially Secure | Phase 01 replaced raw session tokens on containment API with 128-bit `sref_` opaque references (`internal/containment/containment.go`). No user/workspace/tenant isolation exists (single-tenant only; caller holds global admin token). |
| 03 | API keys & sensitive data in browser / logs | Applicable — **Fixed (SEC-01)** | `website/dist/` verified clean: zero `.map` files, zero `VITE_` vars, zero secret patterns, zero `localStorage`/`sessionStorage`/cookies. Found and fixed raw session-ID leak in `internal/killswitch/killswitch.go` (`logEvent`). |
| 04 | Editing prices / business logic manipulation | Not Applicable | Apache-2.0 open-source repo with zero pricing, billing, or subscription functionality. |
| 05 | Negative quantities & numeric manipulation | Applicable — Mostly Secure (Minor Residual) | Body/message/multipart/filename/event/decode budgets enforced across `pipeline.go`, `sse_stream.go`, `decode.go`, `tools.go`, `proxy_http.go`. Residual: `isValidPort` uses `strconv.Atoi` (accepts `"+9090"`/leading zeros — Phase 01 P1-R3); test fixture `examples/local-mcp/server.py:106` uses unchecked `int(Content-Length)`. |
| 06 | Fake payment confirmation | Not Applicable | No payment processing or webhooks exist. |
| 07 | Replay & duplicate operations | Applicable — **Fixed (SEC-02)** | Single-use approval consumption and binding digests exist. Fixed ignored `loadFromDiskLocked()` errors, added rollback on `saveToDiskLocked()` failure, and blocked repeat `Deny` on `StatusDenied`/`StatusExpired` in `internal/approval/approval.go`. |
| 08 | Signup & privilege escalation | Not Applicable (Auth Analog Noted) | No registration, login accounts, or password reset exist. Analogous gap: single static admin token allows caller-supplied `actor`/`approver` strings (no verified identity). |
| 09 | Authentication brute force | Applicable (Admin API & `/metrics`) — Secure with Residual | Phase 01/01.1 hardened rate limiter (`admin_api.go`) with bounded memory, canonical IPs, non-eviction of locked-out buckets, and `overflowInFlight`/`overflowGen` + `trustedIPs` LRU. Residual: during active `10/10` invalid-token overflow lockout, unseen valid IPs receive `429` (deliberate anti-oracle trade-off under single static token). |
| 10 | AI & prompt-injection security | Applicable (Agent-Facing Engine) — Secure by Design | Go security engine is the sole deterministic enforcement authority (no LLM inside enforcement or website). HTML hidden-trap scanning, Unicode Tags decoding, MCP tool poisoning + persistent SHA-256 drift baseline, A2A card drift, and SSE/WS rolling windows are implemented. |
| 11 | XSS & injection | Applicable — **Fixed (SEC-03)** | `website/src/` has zero `dangerouslySetInnerHTML`/`innerHTML`/`eval`/`new Function`; all `target="_blank"` include `rel="noopener noreferrer"`. Fixed regex SVG sanitization bypasses in `internal/shield/shield.go` by switching to `golang.org/x/net/html` fragment parsing. |
| 12 | File upload security | Not Applicable (API/Website) | Zero file upload endpoints exist on the website or HTTP APIs. Outbound `multipart/form-data` bodies are inspected by `internal/proxy/pipeline.go` with strict part count (`100`), filename (`256 B`), and part size (`1 MiB`) caps. |
| 13 | Exposed `.env` files & secrets in Git | Applicable — Clean (External Tool Missing) | Only tracked `.env*` file is `examples/browserless/.env.example` (empty `BROWSERLESS_TOKEN=`). Git history sensitive filename scan returned empty. Regex scan matched only 1 synthetic demo token (`examples/demo/agent.py:20`, `sk-ant-api03-DEMO000...`). Note: `gitleaks` CLI was not installed locally. |
| 14 | Database security | Not Applicable (No SQL/NoSQL DB) | Zero SQL or NoSQL databases exist. File-backed state (`approvals.json`, tool baseline, rule bundles) uses `securefile` (symlink rejection, permission & size checks) and `atomicfile.Write`. |

---

## 5. Additional OWASP-Informed Findings

- **Auth & Sessions:** Admin API and `/metrics` lack built-in TLS and rely on a single static bearer token. No cookies or browser sessions exist on `website/`.
- **API Security:** Added `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY` to `AdminHandler` `writeJSON` (SEC-04) and `Cache-Control: no-store` to `/metrics` (SEC-05). `AdminHandler` still lacks explicit `Host`/`Origin`/CORS controls for browser-adjacent deployments (must remain behind non-browser loopback or TLS reverse proxy).
- **Browser Security (`website/`):** `website/index.html` lacks `<meta http-equiv="Content-Security-Policy">` and `<meta name="referrer">`, and the repo has no hosting header config documenting `CSP` (`frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `HSTS`. Deliberately **not** injected as a blind `<meta>` CSP tag here because Playwright was unavailable to verify Three.js/OGL/Lottie rendering against strict directives.
- **Infrastructure & CI/CD:** `make deployment-security` and `make security-drift` passed. `.github/workflows/ci.yml` includes the new `website` job (validated locally with `actionlint`, **not yet run on GitHub** because working tree is uncommitted). `release.yml` has not executed on a release tag yet.
- **Availability & Abuse Resistance:** Connection caps enforced on `adminLn` (`256`) and `/metrics` (`128`), `MaxHeaderBytes` and `ReadTimeout` on `/metrics`, bounded decoder/multipart/SSE/WS limits. Residual: `isValidPort` duplication (Phase 01 P1-R3); `mcpSrv` timeout review & `run.go` `shutdownAll` listener-close ordering (P1-R4/R5).
- **Watchman-Specific Guarantees:** Dashboard is completely decoupled from enforcement. Policy enforcement fails closed under corrupt approval state (SEC-02) and evidence persistence failure (`proxy/websocket.go`, `proxy/sse_stream.go`).

---

## 6. Severity and Risk Assessment

| ID | Issue | Severity | Status |
|---|---|---|---|
| R-01 | `sandbox.network_mode: inherit` default permits direct child egress bypassing proxies | High | Open — Owner Decision Required |
| R-02 | `tls_interception.enabled: false` default leaves HTTPS `CONNECT` tunnels opaque | High | Open — Owner Decision Required |
| ARCH-01 | Single shared static admin token, caller-supplied `actor`/`approver`, plain HTTP listeners | High (if exposed beyond loopback) | Open — Phase 02+ Architectural |
| SEC-01 | Raw session IDs in `killswitch.Controller.logEvent` audit & evidence records | Medium | **Fixed + Tested** |
| SEC-02 | Ignored `loadFromDiskLocked()` errors, missing save rollback, repeat-`Deny` overwrite in `approval.Manager` | Medium | **Fixed + Tested** |
| SEC-03 | Regex-based SVG sanitization bypasses in `shield.Engine.rewriteSVG` | Medium | **Fixed + Tested** |
| ARCH-02 | Unauthenticated `fetch_proxy` / `forward_proxy` listeners (warn-only on non-loopback) | Medium | Open — Deployment / Phase 02+ |
| WEB-01 | Missing hosting HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`) for `website/` | Low–Medium | Open — Configure at Deploy Host |
| SEC-04 | Missing defensive HTTP headers on `AdminHandler` `writeJSON` | Low | **Fixed** |
| SEC-05 | Missing `Cache-Control: no-store` on `/metrics` | Low | **Fixed** |
| P1-R3..R5 | `isValidPort` accepts `"+9090"`/leading zeros; minor helper duplication & shutdown ordering | Low | Open — Follow-Up Cleanup |
| GOSEC-01 | `gosec` reported 38 Low-severity items (fixed-bound `G602` in `scanner/` + 2 `G104` audit-return ignores in `enforce/engine.go:342,357`) | Informational / Low | Triaged — No High/Med Shown in Truncated Log |

---

## 7. Proof of Verification & Remediation Details

- **SEC-01 ([killswitch.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/killswitch/killswitch.go#L770-L820)):** Applied `maskTargetForStatus(target)` for `scope == SourceSession` and `redact.SanitizeLogString` for `target`/`actor` before formatting `fullMsg`, `audit.Event.Target`, `audit.Event.Method`, and `evidence.Target`. Kept internal `sessionID = target` for backend masking/lookup consistency.
- **SEC-02 ([approval.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/approval/approval.go#L280-L545)):** Returned errors from `loadFromDiskLocked()` in `EvaluateAndConsume`, `Grant`, and `Deny`, and failed closed (`false` / `nil`) in `Get` / `List`. Snapshotted `*rec` prior to mutation and restored on `saveToDiskLocked()` error across `EvaluateAndConsume`, `Grant`, and `Deny`. Rejected `StatusDenied` (`ErrDenied`) and expired records (`ErrExpired`) in `Deny`.
- **SEC-03 ([shield.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/shield/shield.go#L1-L215)):** Replaced `svgScriptRe`, `svgForeignRe`, and `svgEventRe` with `html.ParseFragment` (`atom.Body` context), recursively removing `script`, `foreignobject`, `iframe`, `object`, `embed`, `style`, `handler`, animation tags (`animate`, `set`, `animatetransform`, `animatemotion`) targeting `on*`/`href`/`xlink:href`/`src`/`action`/`formaction`, all `on*` attributes, and `javascript:`/`vbscript:`/`data:` URIs (after stripping ASCII whitespace and control bytes `<= 0x20` / `0x7f`). Parse failures fail closed (`Content: nil`, `Rewritten: true`).
- **SEC-04 ([admin_api.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/enforce/admin_api.go#L670-L678)):** Set `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY` alongside existing `X-Content-Type-Options: nosniff`.
- **SEC-05 ([telemetry.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/telemetry/telemetry.go#L272-L276)):** Added `Cache-Control: no-store`.

---

## 8. Regression Tests Added

1. [internal/killswitch/security_audit_test.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/killswitch/security_audit_test.go): `TestKillSwitchLogEventMasksSessionIDs` — verifies neither short (`short9`) nor long session IDs leak into JSON audit logs or recorded evidence `Target`/`Summary`, and sanitizes newline-injected actors.
2. [internal/approval/security_audit_test.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/approval/security_audit_test.go): `TestApprovalFailClosedOnCorruptStateFile` and `TestApprovalDenyRejectsDeniedAndExpiredAndRollsBackOnSaveError` — verifies corrupt state files fail closed across all 5 methods, repeat `Deny` returns `ErrDenied`, expired `Deny` returns `ErrExpired`, and in-memory record state rolls back on persistence failure.
3. [internal/shield/shield_test.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/shield/shield_test.go): `TestBrowserShieldSVGBypassVectors` — 6 subtests covering `<svg/onload=...>`, entity-/tab-obfuscated `javascript:` `href`, `xlink:href="data:..."`, self-closing `<foreignObject/>` + `<iframe>` + `<style>`, `<animate attributeName="onbegin">` / `<set attributeName="href">`, and unclosed `<script>`.

---

## 9. Commands Executed and Exact Results

| Command | Result |
|---|---|
| `GOTOOLCHAIN=go1.26.12 go test -race -count=1 ./internal/shield/... ./internal/enforce/... ./internal/telemetry/...` | **EXIT 0** (`shield` 1.456s, `enforce` 7.580s, `telemetry` 1.679s) |
| `GOTOOLCHAIN=go1.26.12 go test -race -count=1 ./internal/approval/... ./internal/killswitch/...` (first attempt) | EXIT 1 (compile typo in new `killswitch/security_audit_test.go`: `Writer`->`Stream`, 2-value `KillSession`; `approval` passed 1.616s) |
| `GOTOOLCHAIN=go1.26.12 go test -race -count=1 ./internal/killswitch/... && make fmt-check && make tidy-check && make security-assurance && go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./... && go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` | **EXIT 0** (52s): `killswitch` 1.455s; `gofmt: clean`; `toolchain-consistency: OK`; `source-headers: OK`; `test-source-headers: OK`; `deployment-security: OK`; `security-drift: OK`; `test-verify-release: all checks passed`; `go vet ./...` clean; all 66 packages passed `go test -race -count=1 ./...`; `staticcheck` 0 findings; `govulncheck`: `No vulnerabilities found.` |
| `GOTOOLCHAIN=go1.26.12 go run github.com/securego/gosec/v2/cmd/gosec@v2.22.11 -quiet ./...` | Ran pre-patch (EXIT 1, 59s): `Files: 187`, `Lines: 55303`, `Nosec: 0`, `Issues: 38` (output truncated to 120 lines showing only Low-severity `G602` in `scanner/` and 2 `G104` in `enforce/engine.go:342,357`). **Not re-run post-patch.** |
| Earlier in session (unchanged `website/`): `cd website && pnpm audit && pnpm audit --prod` | **EXIT 0**: `No known vulnerabilities found` |
| Earlier in session (unchanged `website/`): `pnpm run typecheck && pnpm run lint && pnpm run build` | **EXIT 0** (`oxlint` 0 warnings/0 errors; `vite build` 496ms; chunk size warning on `vendor-three`) |
| Earlier in session: `make fuzz-smoke` (32 targets × 10s) | **EXIT 0** (run in Phase 01.1, **not** re-run after this 5-file patch) |

**Tools unavailable locally:** `gh`, `gitleaks`, `semgrep`, `trivy`, `hadolint`, `osv-scanner`, Playwright.

---

## 10. Concise Security Remediation Plan (Ordered by Severity)

1. **High (Owner Decision — R-01):** Decide whether to flip `sandbox.network_mode` default from `inherit` to isolated network namespace/egress enforcement or retain `inherit` with mandatory runtime warning/docs.
2. **High (Owner Decision — R-02):** Decide whether `tls_interception.enabled` stays opt-in `false` or gains a hardened onboarding flow / enterprise strict preset.
3. **High (Phase 02+):** Replace single static admin bearer token with per-principal authenticated sessions/RBAC, server-derived `actor`/`approver`, and TLS termination guidance/enforcement before non-loopback exposure.
4. **Medium (Phase 02+):** Gate non-loopback `fetch_proxy` / `forward_proxy` binds with authentication or fail-closed startup unless explicitly overridden.
5. **Low–Medium (Pre-Launch Hosting):** Configure HTTP security headers on the `website/` deployment host (`Content-Security-Policy` with `frame-ancestors 'none'`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`) and verify visually in a real browser.
6. **Low (Cleanup):** Unify & tighten `isValidPort` (ASCII digits only, reject `"+9090"`/leading zeros — P1-R3), close listeners explicitly in `shutdownAll` (P1-R4/R5), cap `Content-Length` in `examples/local-mcp/server.py`, and re-run `gosec -fmt=json` + `make fuzz-smoke` post-patch to review all 38 gosec entries without truncation.

---

## 11. Remaining Vulnerabilities, Limitations & Unverified Areas

- Several Go packages (`internal/rules/`, `internal/evidence/remote/`, `internal/certgen/`, `internal/signing/`, `internal/media/`, `internal/filescan/`, `internal/skillscan/`, `internal/process/supervisor_darwin.go`, `scripts/release-build.sh`, `internal/mcp/inspect.go:801-1065`, `internal/proxy/forward.go`) received targeted sink greps and automated tests (`go vet`, `go test -race`, `staticcheck`, `govulncheck`), rather than line-by-line manual review in this pass.
- `gosec` output truncated at 120 lines (full JSON dump not yet inspected) and was not re-run post-patch.
- `make fuzz-smoke` was not re-run after this 5-file patch.
- Hosted GitHub Actions `website` job has not run on GitHub (working tree uncommitted); `release.yml` has not executed against a tag.
- Native Windows runtime check (`T-14`) and privileged Linux `CLONE_NEWNET` sandbox execution are unverified in this macOS environment.

---

## 12. Release-Blocking Security Issues

- Explicit owner decisions on **R-01** and **R-02**.
- Multi-principal auth / TLS / non-loopback proxy exposure controls if Watchman is ever exposed beyond loopback.
- Hosting HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`) for `website/` when deployed publicly.
- Executing the new `website` CI job on GitHub and verifying `release.yml` on a tagged release.
- Inspecting full untruncated `gosec` report and re-running `make fuzz-smoke` before public release.

---

## 13. Recommended Future Security Improvements

- Add CI jobs for `gitleaks`, `semgrep`, `gosec` (JSON artifact triage), and container scanning (`trivy`/`hadolint`).
- Add Playwright E2E + CSP-violation smoke checks for `website/`.
- Add GitHub private vulnerability reporting (`SECURITY.md` + GitHub advisory workflow) and branch protection rules requiring CI pass.
- Commission an independent external penetration test prior to enterprise/SaaS launch (covering multi-tenant control plane once Phase 02+ exists).
