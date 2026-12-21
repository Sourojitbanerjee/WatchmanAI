# Phase 9.4 — Security Closure and Sign-Off Report

- Date: 2026-12-21
- Scope: closure review of Phase 9.1 audit, Phase 9.2 remediation, and Phase 9.3 adversarial validation.
- Decision requested: project-owner review before release engineering begins.
- Status: **Conditionally ready for release engineering entry, subject to owner sign-off of the release-blocking items in section 5. This is not an unconditional security certification.**

## Decision summary

Watchman has strong implemented controls on the traffic paths it mediates. All Critical findings identified in Phase 9 were resolved or not present. One High implementation defect found in Phase 9.3 (F9.3-01) was fixed with a failing-before-fix regression test. No open Critical or fixed-scope High implementation defect remains.

Two High architectural limitations remain by design and cannot be fixed in current user-space code: direct subprocess/unproxied network bypass (F-07 / L-01) and opaque CONNECT/HTTPS without TLS interception (L-02). They are documented, but they do not yet have a formally recorded project-owner exception. Release engineering must not start until the project owner accepts these exceptions with deployment guardrails, or blocks release for an OS-level isolation/TLS-termination change.

Phase 9 work is in an uncommitted working tree. Release engineering must start from a reviewed commit after owner sign-off. Phase 10 was not started.

---

## 1. Confirmed security improvements

| Area | Improvement | Evidence |
|---|---|---|
| MCP HTTP listener access (F-01) | Non-loopback MCP listener binds require a bearer token file. `Host` must be `localhost`, an IP literal, or an explicit allowed host. Cross-origin browser requests are rejected unless origins are configured. | `internal/mcp/proxy_http.go`, `internal/cli/runtime/mcp.go`, `internal/cli/runtime/run.go`; Phase 9.2 regression tests. |
| MCP token comparison (F-02) | Bearer token comparison uses SHA-256 plus constant-time compare. | `testPhase92MCPListenerConstantTimeAuth` and helper validation. |
| MCP host context and SSE suppress parity (F-03) | HTTP/bridge target host is set consistently; host-scoped suppressions apply in SSE cross-event scanning. | `internal/mcp/inspect.go`, `internal/mcp/proxy_http.go`; `TestPhase92MCPHTTPSSESuppressParity`. |
| Evidence fail policy default (F-04) | Built-in `evidence.fail_policy` defaults to `fail_closed`. Explicit `warn` remains an operator choice. | `internal/config/defaults.go`; `TestPhase92DefaultEvidenceFailClosed`; evidence failure-path tests. |
| MCP scanning defaults (F-05) | `mcp_input_scanning` and `mcp_tool_scanning` default to enabled; optional controls print a startup warning when disabled. | `internal/config/defaults.go`, `internal/config/load.go`, `internal/cli/runtime/mcp.go`; Phase 9.2 tests. |
| Listener exposure warnings (F-06) | Non-loopback fetch/forward mediation listeners emit validation warnings; MCP non-loopback requires a token. | `internal/config/validate.go`; `TestPhase92NonLoopbackMediationListenerWarns`. |
| Immutable core prompt-injection floor (F9.3-01) | `response_scanning.exempt_domains` now skips only configurable non-core response patterns. Core prompt-injection rules and size fail-closed checks still run. | `internal/scanner/prompt_response.go`; `TestPhase93ResponseExemptDomainDoesNotBypassCorePromptInjection` (failed before fix). |
| Adversarial validation | Added deterministic adversarial tests across scanner, MCP, approval, config, protocol, and new fuzz targets. | Phase 9.3 report; new tests and `FuzzApprovalBindingDigest`, `FuzzMCPListenerInputValidation`. |
| Documentation alignment | Corrected stale limitation text about Ethereum/Solana address validation and documented `exempt_domains` scope. | `docs/known-limitations.md`, `docs/configuration.md`, `docs/security-model.md`, `docs/threat-model.md`. |

---

## 2. Remaining vulnerabilities

### Unfixed confirmed findings

None remain in the Phase 9.1/9.2/9.3 confirmed-defect lists after F9.3-01 was fixed. No Critical finding was recorded in Phase 9.1.

### Remaining High architectural findings (not fixed in code)

| ID | Finding | Current state | Release condition |
|---|---|---|---|
| F-07 / L-01 | Direct subprocess and unproxied network bypass: `watchman exec` and MCP stdio children can open sockets directly; Watchman has no kernel/network-namespace enforcement. | Documented in `docs/known-limitations.md`, `docs/threat-model.md`, `docs/security-model.md`, and `docs/security/phase-9.2-remediation.md`. Runtime process controls and kill switch still apply, but egress inspection does not. | Project owner must accept the deployment guardrail (network namespace/container egress policy or host firewall forcing traffic through Watchman), or block release for OS isolation work. |
| L-02 | Opaque CONNECT/HTTPS when `tls_interception.enabled` is false (the default): only destination, port, and optional SNI are checked; payload DLP/prompt inspection does not run. | Documented; TLS interception support exists when explicitly enabled with a trusted local CA. | Project owner must accept opaque-only deployments, or require TLS interception/egress gateway for payload inspection. |

### Other residual risks already documented

Medium/Low architectural limits L-03 to L-15 remain documented in `docs/security/phase-9.2-remediation.md` and `docs/known-limitations.md`: streaming window limits, binary WebSocket frames when explicitly allowed, pattern-based prompt/DLP detection, remote evidence retention/availability, single evidence writer, Kubernetes NetworkPolicy/CNI limits, platform differences, admin token trust, trusted DNS config, and unexecuted container/cluster runtime behavior.

### Remaining test/tooling gaps

- Live Docker/Compose and Kubernetes cluster runtime enforcement was not executed because the Docker daemon and cluster were unavailable in this environment. Static deployment checks passed (L-15).
- `gitleaks` was not available locally; it is configured in `.github/workflows/ci.yml` and must run in CI or in an environment where the binary is installed.
- Local Go is `1.26.0`; `govulncheck` with that local toolchain reports standard-library vulnerabilities fixed in Go `1.26.12`. The pinned `1.26.12` toolchain reports 0 reachable vulnerabilities. Release engineering must use the pinned toolchain.
- Some Phase 9.1 adversarial test gaps are covered only partially: concurrent hot reload during in-flight MCP requests (T-06), kill switch/containment during active streams (T-08), real filesystem symlink-swap races (T-09), per-transport MCP private/metadata SSRF tests (T-13), and Windows-specific process/file tests (T-14). Existing tests and fuzzing cover the main paths, but these should remain on the Phase 10 test backlog.

---

## 3. Accepted residual risks

**No residual risk has been formally accepted by the project owner yet.** The following require explicit owner acceptance before release engineering begins:

1. **High residual risk R-01 (F-07/L-01):** direct child/unproxied network traffic is not mediated. Deployment must isolate untrusted children and force egress through Watchman.
2. **High residual risk R-02 (L-02/L-03):** HTTPS CONNECT payloads are not inspected unless TLS interception or a terminating/egress gateway is deployed.
3. **Medium/Low residual risks R-03 to R-15:** documented architectural limits L-04 to L-15, including pattern-matching false negatives, streaming windows, remote evidence best-effort/retention, Kubernetes CNI assumptions, platform differences, and trusted DNS/admin token boundaries.

If the owner accepts R-01 and R-02 with these deployment conditions, the remaining documented limits can be carried as accepted operational risks. If the owner does not accept either High risk, release is blocked until the architecture adds OS-level network isolation or mandatory payload inspection.

---

## 4. Test coverage and validation evidence

### Phase 9.4 reproducibility re-run (current working tree)

| Command | Exit code | Result |
|---|---:|---|
| `go test -count=1 ./...` | 0 | All packages passed. |
| `make security-assurance` | 0 | Toolchain consistency, source headers, deployment security, security drift, `go vet`, and full `go test -race -count=1 ./...` passed. |
| `GOTOOLCHAIN=go1.26.12 go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` | 0 | 0 reachable vulnerabilities; 1 vulnerability in required modules not called. |
| `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...` | 0 | No findings. |

### Phase 9.3 validation evidence (same code tree before documentation-only closure edits)

| Command | Exit code | Result |
|---|---:|---|
| `go test -count=1 ./...` | 0 | All packages passed. |
| `go test -race -count=1 ./...` | 0 | All packages passed under race detector. |
| `go vet ./...` | 0 | No findings. |
| `make fuzz-smoke` | 0 | All 24 fuzz targets passed at 10s each, including two new targets. |
| Extra 8 existing fuzz targets at 5s each | 0 each | All passed. |
| `make check-deploy` | 0 | Static Dockerfile, Compose, Kubernetes kustomize render, and runtime config validation passed. |
| `make check-toolchain`, `make source-header-check`, `make check-drift` | 0 | Passed. |
| `make fmt-check`, `make tidy-check`, `go mod verify` | 0 | Clean. |
| `docker info` | 1 | Docker daemon unavailable; live container test not run. |

### Regression coverage for resolved security defects

- F-01 to F-06: Phase 9.2 regression tests in `internal/mcp/phase9_2_remediation_test.go`, `internal/config/phase9_2_remediation_test.go`, `internal/cli/runtime/phase9_2_remediation_test.go`, `internal/cli/runtime/phase9_2_warning_test.go`, and `internal/enforce/phase5_integration_test.go`.
- F9.3-01: `internal/scanner/phase9_3_adversarial_test.go` — failed before fix, passed after fix.
- Phase 9.3 adversarial tests and fuzz targets cover all 14 areas in the requested matrix; full mapping is in `docs/security/phase-9.3-adversarial-validation.md`.

### Validation limitations

Live container/Kubernetes runtime, remote evidence sink, Windows runtime, and CI-hosted GitHub Actions were not executed in this environment. `gitleaks` was not run locally. These are recorded as remaining validation gaps, not as passed checks.

---

## 5. Release-blocking issues

Release engineering must not begin until the project owner resolves or explicitly accepts these items:

1. **Owner exception sign-off for High architectural risks R-01 and R-02.** No formal acceptance is recorded yet. Without acceptance, R-01/R-02 block release.
2. **Reviewed commit/freeze.** All Phase 9.1/9.2/9.3/9.4 documents and code/test changes are currently uncommitted/untracked. Release engineering must start from a reviewed commit, not a dirty working tree.
3. **Pinned toolchain enforcement.** Release checks must use Go `1.26.12` (the local `1.26.0` binary reports standard-library vulnerabilities that are fixed in `1.26.12`).
4. **Pending environment validation before release-candidate sign-off.** Run `gitleaks`, live Docker/Compose smoke, and Kubernetes NetworkPolicy/cluster checks in an environment that supports them. Static checks passing does not prove runtime enforcement (L-15).

No open Critical code defect is known. F9.3-01 is fixed with regression coverage and does not block release.

---

## 6. Recommended next steps

1. Project owner reviews this report, Phase 9.1–9.3 records, and the deployment constraints in `docs/known-limitations.md`.
2. Record explicit acceptance or rejection of R-01 (subprocess/unproxied bypass) and R-02 (opaque HTTPS without TLS interception). Keep the formal sign-off with the release record.
3. Fix the release basis: review the diff, commit the Phase 9 code/tests/reports, and tag or record the commit used for release engineering.
4. In release engineering, run the pinned Go `1.26.12` pipeline: `go test -count=1 ./...`, `go test -race -count=1 ./...`, `make fuzz-smoke`, `make security-assurance`, `govulncheck`, `staticcheck`, and `gitleaks` in CI.
5. Complete live deployment validation: container build/run smoke, Compose check, and cluster NetworkPolicy/evidence-volume checks with `scripts/check-deployment-security.sh` plus the runtime tests.
6. Address the partial test gaps T-06, T-08, T-09, T-13, and T-14 in the next test-hardening cycle; verify Windows ACL/process behavior on a Windows runner.
7. Keep the documented boundaries visible in release notes and deployment guides. Do not advertise complete prompt-injection protection, full traffic mediation, immutable remote retention, or unimplemented capabilities such as OTLP export.

---

## Owner sign-off block

- Owner decision: [ ] Accept High exceptions R-01 and R-02 and allow release engineering entry; [ ] Reject / block release pending architectural change.
- Owner name / date:
- Accepted deployment guardrails (network isolation, TLS interception/egress gateway, pinned toolchain):
- Release-engineering commit:

This report is a closure assessment, not an unconditional security certification. Phase 10 must not start automatically.
