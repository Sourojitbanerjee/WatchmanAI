# Phase 16 — Security Architecture Remediation and Adversarial Validation Report

- **Date:** 2026-12-24
- **Repository:** `github.com/Sourojitbanerjee/WatchmanAI`
- **Baseline revision:** `main` at `3dd9de734921f71120737e29e960dd2c3a2884ca` (Phase 16 changes are local working-tree changes unless subsequently committed by the owner).
- **Scope:** Go backend and security infrastructure only. No website or frontend files were changed.
- **Report type:** Implementation summary, adversarial test evidence, and security assessment. This is **not** an independent security audit and does **not** claim complete traffic mediation.

## 1. Executive Assessment

Watchman now has two concrete, tested improvements that reduce the Phase 9.4 high risks:

1. **R-01 mitigation:** an opt-in, fail-closed `sandbox.network_mode: deny` for supervised child processes. It uses OS enforcement (macOS Seatbelt `(deny network*)`; Linux `CLONE_NEWNET`) and fails closed on unsupported or unprivileged platforms. The default `inherit` preserves backward compatibility and still allows direct child sockets.
2. **R-02 technical containment:** opaque CONNECT decisions, responses, and durable evidence explicitly label `inspection_scope` and `payload_inspection`; opaque payloads are not presented as inspected. TLS interception now fails closed when enabled without a loaded CA cache, records blocked evidence for handshake and upstream certificate validation failures, and rejects unsafe hot-reload changes.

**Nothing in this report accepts R-01 or R-02 on behalf of the project owner.** Both remain high residual architectural risks in the default configuration. Release approval still requires the explicit owner decision block in section 9. The remaining test-gap status is honest: T-06, T-08, T-09, and T-13 now have passing local/race evidence; **T-14 (Windows runtime process and filesystem behavior) remains open and unverified**.

## 2. Part A — R-01 Direct Network Bypass

### 2.1 Process and network architecture findings

| Process path | Default network behavior | OS supervision / confinement |
|---|---|---|
| `watchman exec` child | Direct TCP/UDP/DNS sockets possible; bypasses Watchman listeners | Process groups, rlimits/Job Objects, env sanitization, optional sandbox |
| MCP stdio child | Same direct-socket bypass | Same `process.Start` supervision |
| Any unproxied host application | Direct sockets possible | Outside Watchman boundary |
| Proxied HTTP/CONNECT/WebSocket/MCP traffic | Watchman applies destination/SSRF/DLP/policy controls | Proxy and MCP mediation paths |
| Proxy configuration (`HTTP_PROXY`, etc.) | Advisory only; a child or app can ignore it | No kernel enforcement without OS isolation |

Before Phase 16, Linux supervision applied process groups, parent-death signal, and `prlimit64` but no network namespace; macOS Seatbelt denied only selected credential paths and did not deny network; Windows Job Objects controlled process trees only; the proxy was never a kernel egress boundary. A child could therefore open direct sockets and bypass SSRF, DLP, prompt, policy, and approval controls.

### 2.2 Enforcement approaches evaluated

- **OS firewall / host egress rules:** enforceable outside Watchman, but requires host administration and platform-specific rule management; not portable inside the process supervisor. Recommended for unproxied applications.
- **Network namespaces:** enforceable on Linux via `CLONE_NEWNET`; requires `CAP_SYS_ADMIN`/root or a configured user-namespace setup, and fails closed when unavailable. Implemented for `network_mode: deny`.
- **Container/Kubernetes egress policy:** enforceable at deployment level for containerized workloads; required for unproxied workloads or when a child needs egress through Watchman. Not managed by the process supervisor.
- **Dedicated network isolation:** valid deployment architecture, but outside the single-binary supervisor.
- **Platform-specific mechanisms:** macOS Seatbelt `(deny network*)` is available and tested live on this host; Windows has no equivalent Job Object network restriction, so `deny` fails closed with `ErrUnsupported`.
- **Rejected:** proxy-variable-only or portable fake isolation. It would not enforce a boundary and would create a false security claim.

### 2.3 Implemented changes

- `internal/config/{schema.go,defaults.go,validate.go}`:
  - Added `sandbox.network_mode` with `inherit` (default) and `deny`.
  - Validation rejects unknown values and requires `sandbox.enabled: true` for `deny`.
- `internal/process/capabilities.go`: added `network_deny` capability reporting.
- `internal/process/supervisor_darwin.go`:
  - Seatbelt profile adds `(deny network*)` when `network_mode: deny`.
  - Requires a validated workspace and fails closed if Seatbelt is unavailable even with best-effort sandboxing.
  - Applies process-group teardown as before.
- `internal/process/supervisor_linux.go`:
  - Adds `CLONE_NEWNET` to child attributes for `network_mode: deny`; start fails closed if the namespace cannot be created.
  - Preserves existing process-group, parent-death, and `prlimit64` behavior.
- `internal/process/supervisor_{other_unix,windows,wasm}.go`: `network_mode: deny` returns `ErrUnsupported`; no silent fallback to inherit.
- `internal/process/phase16_network_test.go` and `internal/process/phase16_windows_test.go` cover the bypass/deny behavior and the Windows fail-closed boundary.

### 2.4 What was technically fixed vs. still unresolved

**Fixed / enforced when configured:**
- Supervised children can be placed in an OS-enforced no-network boundary on macOS and Linux.
- Unsupported Linux privilege and unsupported platforms fail closed instead of silently inheriting network access.
- Supervised child direct-TCP bypass is demonstrated in a helper-process test under `inherit` and denied under `deny` on this macOS host.

**Unresolved residual risk:**
- The default remains `inherit` for backward compatibility. A default deployment still has the R-01 bypass unless `sandbox.network_mode: deny` or external network isolation is enabled.
- `deny` blocks **all** child network access, including loopback, DNS, and the Watchman proxy. A child that must reach Watchman requires an external namespace/container/gateway design rather than relying on `deny` in the same network namespace.
- Linux native `CLONE_NEWNET` runtime behavior was not executed on this host; failure without privilege is the expected fail-closed path. `CAP_SYS_ADMIN`/root is required.
- Windows and other Unix variants do not support `deny`; they fail closed and require host firewall or container egress policy.
- Unproxied host applications remain outside Watchman's process boundary.

## 3. Part B — R-02 HTTPS / CONNECT Inspection

### 3.1 Current architecture and what can be inspected

| CONNECT mode | What Watchman inspects | Payload visibility | Metadata / evidence label |
|---|---|---|---|
| TLS interception off (default) | Destination host/port, SSRF floor, optional SNI checks | **Opaque**; encrypted payload not inspected | `inspection_scope=opaque_connect`, `payload_inspection=unavailable`; 200 header `X-Watchman-Inspection-Scope: opaque_connect` |
| TLS interception on, domain in `passthrough_domains` | Destination/port/SNI and policy; payload remains encrypted | **Opaque** | `inspection_scope=opaque_passthrough`, `payload_inspection=unavailable`; header `opaque_passthrough` |
| TLS interception on, active interception | Destination/SNI, decrypted HTTP request/response headers/body, DLP, prompt/policy, WebSocket frames | Available **only after** a successful TLS handshake | `inspection_scope=tls_intercept`, `payload_inspection=available_after_tls_handshake`; header `tls_intercept` |
| TLS interception on but CA cache missing | Fail closed; no tunnel is established | Not available | blocked `tls_handshake_failed`, scope/payload marked unavailable |
| Client TLS handshake failure | Blocked; upstream connection not reached | Not available | blocked `tls_handshake_failed` evidence |
| Upstream certificate validation failure | Blocked; upstream HTTP request not sent | Not available | blocked `tls_validation_failed` evidence and HTTP 502 |

Certificate handling remains the local ECDSA CA and leaf-cache architecture in `internal/certgen` (cache entries capped at CA `NotAfter`). Trust-store distribution and certificate lifecycle operations are operator responsibilities; no automatic OS trust-store installation is claimed. Existing redaction and streaming controls continue to apply after decryption.

### 3.2 Implemented protections

- `internal/proxy/forward.go`:
  - CONNECT decisions set `inspection_scope` and `payload_inspection` metadata.
  - CONNECT 200 response includes `X-Watchman-Inspection-Scope`.
  - TLS interception enabled without a loaded certification cache now blocks fail-closed (instead of silently relaying opaque traffic).
  - TLS client handshake failures emit blocked `tls_handshake_failed` evidence.
  - Upstream TLS certificate validation errors emit blocked `tls_validation_failed` evidence and preserve the fail-closed HTTP 502 response.
  - Added `isTLSCertValidationError` for `x509.UnknownAuthorityError`, `x509.HostnameError`, and `x509.CertificateInvalidError`.
- `internal/proxy/proxy.go`: `UpdateConfig` rejects hot reload that changes TLS interception `enabled`, CA paths, certificate TTL, or cache size, and rejects enabling interception without a loaded CA cache; restart is required.
- `internal/blockreason/blockreason.go`: added `tls_handshake_failed` and `tls_validation_failed` reason codes.
- `internal/enforce/engine.go`: evidence summaries include an `[watchman_inspection: scope=... payload=...]` marker so durable receipts do not imply payload inspection for opaque tunnels.

### 3.3 What remains unresolved

- The default remains `tls_interception.enabled: false`; R-02 remains an owner decision.
- Opaque CONNECT still does not inspect DLP/prompt/policy content. Labels make the limitation explicit; they do not remove it.
- WebSocket over an opaque CONNECT tunnel is also opaque; interception or an external TLS-terminating gateway is required for frame inspection.
- Local CA trust distribution, rotation, and client pinning are deployment responsibilities. The project does not automatically install or rotate the CA in OS trust stores.
- Sensitive-data redaction is applied to inspected/logged paths and findings; it cannot redact bytes that are never decrypted.
- No real external CA deployment or production TLS endpoint was tested in this stage.

## 4. Part C — Adversarial Tests Added

| Test | Coverage |
|---|---|
| `TestPhase16DirectChildNetworkBypassAndDenyMode` (`internal/process`) | Helper child direct TCP succeeds under `inherit` (R-01 proof) and is blocked under `deny` on macOS Seatbelt; Linux `CLONE_NEWNET` path runs or skips only on unavailable namespace privilege; Windows expects `ErrUnsupported`. |
| `TestPhase16SandboxNetworkModeCapabilities` | Capability summary and Darwin Seatbelt network-deny reporting. |
| `TestPhase16SandboxNetworkModeValidation` (`internal/config`) | Default `inherit`, validation of `deny` requiring `sandbox.enabled`, rejection of unknown modes. |
| `TestPhase16OpaqueConnectLabelsInspectionScopeAndDoesNotInspectPayload` (`internal/proxy`) | CONNECT 200 header, decision metadata labels, secret-like payload passes untouched through opaque tunnel (proves no payload inspection). |
| `TestPhase16TLSHandshakeFailureFailsClosed` | Non-TLS/malformed handshake on intercepted CONNECT produces blocked `tls_handshake_failed` evidence and never reaches upstream. |
| `TestPhase16TLSUpstreamCertificateValidationFailure` | Self-signed/untrusted upstream certificate yields HTTP 502 and blocked `tls_validation_failed` evidence; upstream handler is not invoked. |
| `TestPhase16ConnectFailsClosedWhenEvidenceFails` | Evidence-store failure blocks CONNECT with `evidence_failure` instead of allowing. |
| `TestPhase16UpdateConfigRejectsUnsafeTLSInterceptionChanges` | Hot reload enabling/changing TLS interception CA/cache is rejected and active config is unchanged. |
| `TestPhase16IPv6AndMalformedConnectInputsBlocked` | IPv6 link-local, IPv4-mapped loopback, and metadata IPv6 targets blocked; malformed CONNECT target returns 400. |
| `TestPhase16ProxyShutdownAndRestart` | Proxy listener refuses connections after shutdown and restarts with healthy `/healthz`. |
| `TestPhase16T08KillSwitchClosesActiveConnectTunnel` | Active CONNECT tunnel is closed promptly by `KillSession`. |
| `TestPhase16T08KillSwitchStopsActiveSSEWithEvidence` | Active SSE stream stops promptly on `KillSession`; evidence records `stream_cancelled=true` and `partial_forwarded=true`. |
| `TestPhase16T08KillSwitchClosesActiveWebSocketWithEvidence` | Active WebSocket relay stops promptly; terminal evidence records cancellation and partial forwarding. |
| `TestPhase16T08MCPHTTPActiveSSEStopsOnKillSwitchWithEvidence` | Active MCP HTTP SSE stream stops when its tracked connection is closed; evidence records cancellation and partial forwarding. |
| `TestPhase16T09SymlinkSwapRace` (`internal/securefile`) | Repeated real filesystem swap between regular file and outside symlink; `Read` with `RejectSymlink` never returns the outside secret. |
| `TestPhase16T09ConfigSymlinkSwapRace` (`internal/config`) | Repeated config path swap between regular config and symlink; `readStableRegularFile` never returns symlink target content. |
| `TestPhase16T09EvidenceVerifySymlinkSwapRace` (`internal/evidence`) | Repeated receipt path swap between real receipt and symlink to decoy receipt; `VerifyPath` never authenticates the decoy. |
| `TestPhase16T13MCPTransportMetadataSSRFFloor` (`internal/mcp/transport`) | Default MCP dialer, HTTP client, and WebSocket client reject metadata/link-local/IPv4-mapped/NAT64-style addresses while allowing operator-configured loopback private upstreams. |
| `TestPhase16T13MCPHTTPHandlerBlocksMetadataUpstream` (`internal/mcp`) | MCP HTTP handler blocks a cloud-metadata upstream promptly with 502 instead of connecting. |
| `TestPhase16T06ConcurrentHotReloadDuringInFlightMCPRequests` (`internal/mcp`) | Concurrent hot reload and in-flight `InspectRequest`/`InspectResponse` calls under `-race`; final policy state verified. |
| `TestPhase16T14...` (`internal/process`, `internal/securefile`, Windows build tag) | Windows fail-closed revision and baseline secure-file compile/run tests; compile-only in this environment. |

Existing adversarial coverage in `internal/proxy/phase8_8_redteam_test.go`, `internal/proxy/phase16_adversarial_test.go`, `internal/mcp/phase9_3_adversarial_test.go`, and existing DNS/redirect/WebSocket/fuzz tests continues to cover malformed HTTP/WS/DNS/redirect behavior.

## 5. Part D — Existing Test Gaps

| Gap | Status after this stage | Evidence / limit |
|---|---|---|
| **T-06** Concurrent hot reload during in-flight MCP requests | **Covered by new test** | `TestPhase16T06ConcurrentHotReloadDuringInFlightMCPRequests` passes under `-race`; builds on `TestPhase86InspectorConfigIsolationAndAtomicUpdate`. |
| **T-08** Kill switch during active streams | **Covered by new tests and implementation** | Proxy SSE, WebSocket, CONNECT, and MCP HTTP SSE tests pass. Proxy SSE now registers in `ConnRegistry` so cancellation closes upstream; MCP SSE cancellation now records `stream_cancelled` / `partial_forwarded` evidence. Signed receipt schema still carries markers in reason text/metadata, not a dedicated field. |
| **T-09** Real filesystem symlink-swap races | **Covered by new tests** | Real swap races for securefile reads, config reads, and evidence verification pass. Host is Unix/macOS; Windows symlink privilege behavior remains T-14. |
| **T-13** MCP private/metadata SSRF across transports | **Covered by new tests** | HTTP/SSE/WS default dialer floor and private-loopback allowance tests pass; metadata upstream HTTP handler test passes. L-06 remains documented residual policy. |
| **T-14** Windows-specific process and filesystem tests | **Open / not completed** | Windows tests exist and cross-compile with `GOOS=windows go test -c`; no native Windows runtime was available to execute process Job Object, ACL, symlink, or network-denial tests. Do not mark complete until a Windows runner passes them. |

## 6. Part E — Documentation Updated

- [docs/security-model.md](security-model.md): platform process isolation, network_mode behavior, CONNECT inspection labels, TLS fail-closed boundaries.
- [docs/threat-model.md](threat-model.md): explicit boundaries, threat #16 mitigation/residual risk, threat #4 opaque payload labeling.
- [docs/known-limitations.md](known-limitations.md): R-01/R-02 updated limitations, L-06 MCP private upstream note, platform limits, Phase 16 test-gap status.
- [docs/architecture.md](architecture.md): Phase 16 phase entry, runtime flow, CONNECT/stream/network-mode architecture notes.
- [SECURITY.md](../SECURITY.md): clarifies Phase 16 controls and that R-01/R-02 are not accepted on the owner's behalf.
- This report: `docs/phase16-security-remediation-report.md`.

## 7. Verification Performed

All commands were run locally on `darwin/arm64`, Go `1.26.12`.

| Check | Result |
|---|---|
| `go test -count=1 ./...` | **Exit 0** (all packages passed). |
| `go vet ./...` | **Exit 0**. |
| `go test -race -count=1 ./...` | **Exit 0**. |
| `go test -race -count=1 -run 'TestPhase16(T06|T08|T09|T13)' ./internal/config ./internal/process ./internal/proxy ./internal/mcp ./internal/mcp/transport ./internal/securefile ./internal/evidence` | **Exit 0**. |
| `GOOS=windows go test -c -o /tmp/phase16-process-windows.test.exe ./internal/process && GOOS=windows go test -c -o /tmp/phase16-securefile-windows.test.exe ./internal/securefile` | **Exit 0** (compile-only; not a Windows runtime test). |
| Short fuzz runs (5s each): `FuzzConfigLoad`, `FuzzIPClassification`, `FuzzPolicyEvaluation`, `FuzzRedirectDestinationValidation`, `FuzzParseClientHelloSNI`, `FuzzInspectMCPAndA2A`, `FuzzVerifyBytes`, `FuzzSSEReader`, `FuzzValidateFrameHeader` | **Exit 0** for all targets. |
| Live macOS Seatbelt network behavior | Covered by `TestPhase16DirectChildNetworkBypassAndDenyMode`: inherit helper connected directly; deny helper failed to connect. |

**Not run / unavailable in this environment:**
- Native Linux `CLONE_NEWNET` runtime test (including privileged and unprivileged behavior).
- Native Windows process/ACL/symlink runtime tests (T-14).
- Docker image build/smoke, Compose runtime, Kubernetes cluster/NetworkPolicy runtime.
- Real local-CA OS trust-store deployment or production TLS endpoint validation.
- Independent security audit or penetration test.
- `govulncheck` and release signing/verification checks were not rerun in this stage. The Phase 15 baseline finding `GO-2026-7150` in `github.com/gobwas/ws v1.5.0` remains an unresolved release-supply-chain item unless upgraded separately; it is not claimed fixed here.

## 8. Residual Risks and Recommended Deployment Guardrails

| Risk / decision | Status | Recommended guardrail |
|---|---|---|
| R-01 direct child / unproxied sockets | **Open owner decision**; partially mitigated by opt-in `deny` | Do not treat default `inherit` as mediation. For `watchman exec`/MCP stdio children that do not need Watchman connectivity, enable `sandbox.enabled: true` + `network_mode: deny`. When children must reach Watchman, use a dedicated network namespace/container egress policy that allows only Watchman endpoints. Isolate unproxied host apps with host firewall/NetworkPolicy. |
| R-02 opaque HTTPS/CONNECT | **Open owner decision**; technically contained and labeled | Treat default CONNECT as destination/SNI policy only. For payload inspection, require TLS interception with a locally trusted, managed CA, or terminate TLS at a trusted egress gateway. Review `passthrough_domains` as explicitly uninspected. Monitor `inspection_scope`/`payload_inspection` labels in evidence. |
| TLS CA lifecycle and trust store | Residual operational risk | Protect CA private key with restrictive permissions; distribute trust deliberately; plan rotation; test client trust and failure modes before production. |
| TLS interception failure behavior | Reduced risk | Verify client handshake and upstream certificate failures stay fail-closed; monitor blocked `tls_handshake_failed` / `tls_validation_failed` events and 502 responses. |
| MCP private upstreams (L-06) | Documented Low residual risk | Confirm whether private MCP upstreams are intended; restrict network reachability or scan upstream before startup; non-overridable metadata/link-local floor remains enforced. |
| Evidence durability and fail-closed policy | Existing controls | Keep `evidence.fail_policy: fail_closed`; protect signing/CA keys; use remote evidence retention where required. |
| Windows/Linux runtime validation | Open | Run T-14 on a native Windows runner and run privileged/unprivileged Linux `CLONE_NEWNET` tests in CI before claiming those platform behaviors. |
| Release hygiene / dependency finding | Open (outside Stage 16 code scope) | Clean the working tree and resolve or explicitly accept Phase 15 findings (`GO-2026-7150`, release verifier, container/Kubernetes runtime validation) before release. |

## 9. Owner Decision Block — NOT SIGNED BY PHASE 16

Phase 16 does **not** accept R-01 or R-02 for the project owner. The owner must record an explicit decision before release.

- Owner decision for **R-01**: [ ] Accept with the deployment guardrails above; [ ] Reject / block release pending further architectural isolation work.
- Owner decision for **R-02**: [ ] Accept with the deployment guardrails above; [ ] Reject / block release pending mandatory payload-inspection architecture.
- Owner name: ______________________________
- Owner date: ______________________________
- Approved release scope and deployment guardrails: ________________________________________________
- Signature / decision record: ________________________________________________

## 10. Honest Limitations

- This work is source review, implementation, and local automated testing. It is not an independent audit, certification, or proof of complete traffic mediation.
- Passing tests show the tested paths and failure behavior on this host; they do not prove every operating-system, kernel, container, or network configuration.
- Opaque CONNECT remains opaque by definition; labels improve honesty and evidence fidelity but do not create payload visibility.
- Default `sandbox.network_mode: inherit` preserves existing behavior and therefore preserves R-01 unless operators use the new deny mode or external isolation.
- T-14 remains incomplete until executed on a real Windows environment.
