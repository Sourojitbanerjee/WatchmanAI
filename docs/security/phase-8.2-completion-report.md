# Phase 8.2 — Completion Report

## 1. Required metrics

| Metric | Result |
|---|---:|
| Discovered network paths | 27 |
| Fully enforced | 14 |
| Partially enforced | 7 |
| Observed only | 0 |
| Unprotected | 3 |
| Unsupported | 3 |
| Enforcement gaps | 71 |
| Tests added | 15 |
| Tests passed | 15 |

The 71 findings are 68 control-level missing-control findings plus 3 cross-transport consistency findings. Breakdown by category:

| Category | Count |
|---|---:|
| `network_path_without_enforcement` | 7 |
| `untracked_outbound_connection` | 7 |
| `inconsistent_enforcement_across_transports` | 3 |
| `missing_detection` | 6 |
| `prompt_injection_bypass` | 8 |
| `secret_detection_bypass` | 7 |
| `decision_not_enforced` | 6 |
| `incomplete_evidence` | 8 |
| `missing_session_isolation` | 6 |
| `missing_connection_cleanup` | 6 |
| `redirect_safety_gap` | 3 |
| `tls_verification_gap` | 3 |
| `stream_boundary_bypass` | 1 |

## 2. Deliverables

1. **Centralized registry** — `internal/egress/registry.go`: stable path IDs, transport, protocol, direction, scope, classification, enforcement components, source code paths, control matrix, capabilities, gap notes, deterministic `Entries()`/`CanonicalJSON()`, strict registration validation, and 27 built-in paths (`egress.Builtin()`).
2. **Coverage checker** — `internal/egress/check.go`: `Analyze` derives missing controls, produces deterministic categorized findings, computes metrics, and flags inconsistent enforcement across equivalent transports. `internal/egress/callsites.go`: `CheckUntrackedCallSites` performs an AST-based audit of non-test Go source for unregistered outbound network call sites.
3. **Classification report** — `docs/security/phase-8.2-network-path-classification.md` (all 27 paths, statuses, missing controls, findings, unsupported transports, limitations).
4. **Registry/enforcement tests** — `internal/egress/registry_test.go` and `internal/egress/enforcement_test.go` (15 new test functions total across all three test files; includes 22 invalid-registration subtests).
5. **Actual network integration tests** — `internal/egress/integration_test.go`, using local `httptest` HTTP/TLS/SSE fixtures:
   - Proxy fetch/forward: prompt-injection block, SSRF metadata block, request DLP secret block without upstream hit, raw-secret-free evidence, clean ALLOW with per-session evidence isolation.
   - MCP HTTP listener SSE: cross-event split prompt-injection block, blocked-decision evidence, session-to-agent binding rejection without upstream hit, DELETE session cleanup, `ConnRegistry` active-handle return to zero.
   - Evidence endpoint guard: private loopback refusal by default, TLS verification failure without trusted CA, successful guarded fetch with explicit private allowance and trusted CA.
6. **Updated architecture documentation** — `docs/security/phase-8-architecture.md` Section 5 documents the registry, checker, call-site audit, integration tests, and explicit boundary limits.
7. **Completion report** — this document.

Files added:

- `internal/egress/registry.go`
- `internal/egress/check.go`
- `internal/egress/callsites.go`
- `internal/egress/registry_test.go`
- `internal/egress/enforcement_test.go`
- `internal/egress/integration_test.go`
- `docs/security/phase-8.2-network-path-classification.md`
- `docs/security/phase-8.2-completion-report.md`

Files modified:

- `internal/mcp/proxy_http.go` — clears MCP chain state when the stdio-to-HTTP bridge closes and when an MCP HTTP session is deleted, closing a session-state cleanup gap.
- `docs/security/phase-8-architecture.md` — added Phase 8.2 architecture section and updated limitations numbering.

No dependencies were added. No commit, push, tag, release, or publish was made.

## 3. Validation executed

All commands were run from the repository root with Go toolchain `go1.26.12`; Staticcheck v0.8.2.

| Command | Result |
|---|---|
| `gofmt -s -l .` | Exit 0, no output |
| `go vet ./...` | Exit 0, no findings |
| `go test -count=1 ./...` | Exit 0, all packages `ok` (full existing suite plus new `internal/egress`) |
| `go test -race -count=1 ./internal/egress ./internal/mcp ./internal/proxy` | Exit 0, all `ok`, no races |
| `staticcheck ./...` | Exit 0, no output |

No pre-existing test failures were observed in the final full-suite run.

Focused checks also executed:

- `go test -count=1 ./internal/egress` — pass; all 15 new test functions and 22 invalid-registration subtests passed.
- Repository call-site audit test (`TestRepositoryHasNoUntrackedOutboundCallSites`) — pass, **0** untracked outbound call-site files after registering `cli.admin_client.http` and adding `internal/scanner/core.go` to `dns.resolution`.
- `TestBuiltinCodePathsExist` — pass; all referenced source files exist.
- Determinism tests — registration-order-independent canonical JSON and deterministic analysis JSON pass.

## 4. Final security review

1. **Does every actual outbound network path appear in the registry?**
   For discovered Go source outbound call sites, yes: the AST call-site audit reports 0 untracked files and caught `internal/cli/runtime/admin_client.go` during this phase. Non-Go binaries, arbitrary MCP subprocess behavior, and runtime/dynamic sockets cannot be enumerated by source AST; those are explicitly represented as unprotected process paths (`process.raw_tcp.direct`, `process.raw_udp.direct`, `process.unix_socket.direct`) and require host/container closure.

2. **Can any supported transport bypass the enforcement boundary?**
   Yes in defined, documented cases; there is no silent bypass claimed. Known partials: `proxy.connect.opaque` cannot inspect encrypted payload content (prompt/DLP controls missing); `proxy.fetch.http` lacks per-hop redirect evidence and final-hop host attribution; `proxy.forward.http` and `proxy.connect.mitm` do not pre-validate redirect Location targets; `mcp.http.bridge.sse` lacks cross-event rolling inspection; `dns.resolution` does not prompt-scan DNS metadata or evidence individual lookups; `cli.admin_client.http` lacks destination policy/redirect policy/observation; `process.*` direct sockets are unprotected.

3. **Are unsupported paths explicitly identified?**
   Yes: `http2.cleartext`, `http3.quic`, and `dns.encrypted_transport` are `UNSUPPORTED` with explicit reasons; `process.unix_socket.direct` is `UNPROTECTED` and notes the absence of Unix socket mediation; RFC 8441 WebSocket-over-H2 is documented as unsupported.

4. **Can the registry report a false `FULLY_ENFORCED` status?**
   Metadata contradictions are rejected by validation, and tests check every `FULLY_ENFORCED` entry has all required controls/components and no gap finding. However, the registry is curated static metadata verified by tests and call-site audit, not runtime attestation: a future code change could make a claim stale if metadata/tests are not updated, and runtime configuration can disable optional features or select WARN. This limitation is documented; no runtime truth guarantee is claimed.

5. **Are enforcement gaps detectable automatically?**
   Yes: `Analyze` derives missing controls from the control matrix and emits categorized findings; equivalent-transport groups produce inconsistency findings; `CheckUntrackedCallSites` detects unregistered outbound call sites; tests assert required gap categories and categories counts.

6. **Are all security decisions preserved across transport boundaries?**
   Existing enforcement is preserved: full-suite regression passes; new local-network tests prove BLOCK cannot become ALLOW for proxy response injection, SSRF metadata, outbound secret DLP, and MCP SSE cross-event injection; blocked requests do not forward poisoned content or reach upstream where expected. Known partial paths above remain explicit gaps rather than preserved content controls.

7. **Do tests exercise actual network behavior rather than mocked registry entries?**
   Yes: integration tests use real loopback HTTP/TLS/SSE servers, real proxy/MCP listener servers, session store, evidence recorder, and connection registry; call-site and code-path tests validate the real source tree. Not every one of the 27 paths has a new dedicated integration test; the existing repository suite and code inspection cover the others, and this limit is recorded in the classification report.

## 5. Unresolved issues and declaration

Phase 8.2 implementation, tests, documentation, and validation are complete. **The network boundary is not fully enforced and this report does not declare complete network-path security coverage.** Unresolved gaps remain:

- Process-level direct TCP/UDP/QUIC/Unix socket egress is unprotected; host/container network isolation is required.
- Opaque CONNECT content is uninspected; MITM redirect Location pre-validation is absent.
- Fetch redirect-hop evidence/final-host attribution and forward/MITM redirect target pre-validation gaps remain.
- MCP stdio-to-HTTP bridge SSE lacks cross-event rolling inspection.
- CLI admin client lacks destination policy, explicit redirect policy, and evidence observation.
- DNS transport/DoH/DoT/h2c/HTTP/3 and Unix socket mediation are unsupported; DNS lookup metadata lacks prompt-injection and per-lookup evidence.
- Independent external security review has not been performed.

These findings are visible in the registry, classifier report, and runtime checker rather than silently accepted.
