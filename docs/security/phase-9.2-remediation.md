# Phase 9.2 — Security Gap Remediation

- Date: 2026-12-21
- Input: Phase 9.1 final security audit (`docs/security/phase-9.1-security-audit.md`).
- Scope: confirmed findings F-01 to F-07, plus architectural limitations L-01 to L-15.
- Method: reproduce with regression tests before each fix where practical, apply the smallest safe fix, and run existing plus new tests. Architectural limitations were not "fixed" with code that only hides the boundary.

This report does not declare Phase 9 complete. It records what changed, what did not change, and the residual risk.

---

## 1. Remediation matrix — confirmed findings

| ID | Severity | Status | Implementation | Regression test | Validation |
|---|---|---|---|---|---|
| F-01 | Medium | **Fixed** | `internal/mcp/proxy_http.go`: request `Host` must be `localhost`, an IP literal, or an explicit `AllowedHosts` entry; cross-origin browser requests are rejected when no `AllowedOrigins` are configured; JSON error responses on rejection. `internal/cli/runtime/mcp.go` and `run.go`: non-loopback MCP listener binds require a bearer token file; new `--allowed-hosts` / `--mcp-allowed-hosts` flags pass explicit hostnames. | `internal/mcp/phase9_2_remediation_test.go`: `TestPhase92MCPListenerRejectsDNSRebindingHostAndOrigin`, `TestPhase92MCPListenerAllowedHostMalformedOriginAndConcurrency`; `internal/cli/runtime/phase9_2_remediation_test.go`: `TestPhase92MCPListenerExposureValidation`, `TestPhase92MCPListenerAllowedHosts` | Pre-fix test failed (HTTP 200 with `Host: evil.example`, upstream hit=1). Post-fix tests pass; race run passed. |
| F-02 | Low | **Fixed** | `internal/mcp/proxy_http.go`: `extractBearerToken` and `constantTimeTokenEqual` use SHA-256 digests and `subtle.ConstantTimeCompare`, matching the admin API pattern. | `TestPhase92MCPListenerConstantTimeAuth` (helper equality and listener 401/200 paths) | Constant-time comparison is not reliably measurable as a timing test; helper equality and bearer behaviour verified. Tests pass. |
| F-03 | Low | **Fixed** | `internal/mcp/inspect.go`: added `EnsureTarget` and `targetHost`; `NewHTTPHandler` and `RunHTTPBridge` set the upstream target; scanner calls use the hostname part of the target. `internal/mcp/proxy_http.go` SSE cross-event scan now passes `cfg.Suppress`. Tool scan config uses the target host for host-scoped suppression. | `TestPhase92MCPHTTPSSESuppressParity` | Pre-fix test failed (`inspector target` was empty and SSE cross-event scan used `nil` suppression). Post-fix test passes. |
| F-04 | Medium | **Fixed** | `internal/config/defaults.go`: `evidence.fail_policy` defaults to `fail_closed` in `Defaults()`, `EffectiveEvidence()` and `ApplyDefaults()`. Explicit `fail_policy: warn` remains supported. | `internal/config/phase9_2_remediation_test.go`: `TestPhase92DefaultEvidenceFailClosed`; `internal/enforce/phase5_integration_test.go`: `TestPhase5RecordingPoliciesAndFailPolicy/default_fail_policy_blocks_evidence_failure`; updated `internal/config/phase5_config_test.go` default expectation | Pre-fix test failed (default was `warn`). Post-fix tests pass, including storage-failure path returning `evidence_failure`. |
| F-05 | Medium | **Fixed (defaults) / residual opt-in controls** | `internal/config/defaults.go`: `mcp_input_scanning.enabled` and `mcp_tool_scanning.enabled` default to `true`. `internal/config/load.go`: `applySecurityDefaults` sets them true when omitted in YAML, while explicit `false` is respected. `internal/cli/runtime/mcp.go`: startup warning lists disabled optional controls (`mcp_tool_policy`, `mcp_session_binding`, `tool_chain_detection`). Note: `watchman mcp proxy` already auto-enabled input and tool scanning; the gap was the config defaults and the `watchman run --mcp-listen` path. | `TestPhase92DefaultMCPInputAndToolScanningEnabled`, `internal/cli/runtime/phase9_2_warning_test.go`: `TestPhase92OptionalMCPControlWarning` | Pre-fix test failed (`input=false tool=false`). Post-fix default and loaded-config tests pass; warning test passes. Tool policy, session binding and tool-chain detection stay opt-in unless enabled in config; the warning makes that visible. |
| F-06 | Low | **Mitigated** | `internal/config/validate.go`: non-loopback `fetch_proxy.listen` and `forward_proxy.listen` produce warnings; MCP non-loopback requires a token at runtime (F-01). Non-loopback mediation listeners are still allowed, because container/Kubernetes deployments intentionally bind `0.0.0.0` inside a pod or network segment. | `TestPhase92NonLoopbackMediationListenerWarns` | Pre-fix test failed (no warning). Post-fix test passes. Residual risk: warning does not block an operator-chosen non-loopback bind for fetch/forward listeners; network policy or firewall must protect it. |
| F-07 | High (architectural) | **Not fixed — documented** | No code change attempted. This is the same boundary as L-01. | Not applicable (architectural) | Covered by the architectural limitation record below. |

---

## 2. Reproduction and validation summary

Reproduction before fixes (focused tests):

- `TestPhase92DefaultEvidenceFailClosed`: failed with `default evidence fail_policy = "warn", want "fail_closed"`.
- `TestPhase92DefaultMCPInputAndToolScanningEnabled`: failed with `input=false tool=false`.
- `TestPhase92NonLoopbackMediationListenerWarns`: failed with `warnings=[]`.
- `TestPhase92MCPHTTPSSESuppressParity`: failed with empty inspector target.
- `TestPhase92MCPListenerRejectsDNSRebindingHostAndOrigin`: failed with `status=200 upstream_hits=1` for hostile `Host`.

After fixes:

- `go test ./...` passed.
- `go test -race` on the new MCP listener tests passed.
- Failure-path test `default_fail_policy_blocks_evidence_failure` passed.
- Malformed-input and concurrency cases (`malformed Origin`, `ftp://` Origin, 24 concurrent requests with mixed allowed/denied Host) passed.
- `go vet ./...` and the final full test run are recorded in the completion message for this change.

Not run: live Docker container, Kubernetes cluster, remote evidence sink, Windows/WASM runtime, and real TLS interception deployments.

---

## 3. Architectural limitations — disposition

These are not fixed with superficial code changes. Each row states why not, what architectural change is required, current protection, and residual risk.

| ID | Limitation | Severity | Why it cannot be fixed safely in current architecture | Architectural change required | Current protection | Residual risk |
|---|---|---|---|---|---|---|
| L-01 / F-07 | Direct network bypass by supervised subprocesses (`watchman exec`, MCP stdio child) and unproxied processes | High | Watchman is a user-space mediation proxy. A child process can open sockets directly; there is no kernel hook. Redirecting syscalls or forcing environment proxy variables is bypassable and would give a false guarantee. | OS-level egress isolation: network namespace or container per child with only a Watchman egress proxy reachable, or host firewall/netfilter rules with forced proxy. Requires platform support (Linux netns/nftables/landlock-like egress, macOS sandbox/network extension, Windows firewall/job controls). | Kill switch and containment act on tracked processes; OS limits, env sanitization and optional workspace sandbox are applied; all Watchman-mediated traffic (fetch, forward, CONNECT, MCP, A2A, WS) is inspected. Documentation states the boundary. | Complete bypass of SSRF, DNS pinning, DLP, prompt-injection, policy and approval controls by any child or local process that does not use Watchman's mediated paths. Deploy untrusted subprocesses only inside network isolation that forces traffic through Watchman. |
| L-02 | Opaque HTTPS via CONNECT when TLS interception is disabled (default) | High | Inspecting TLS payload requires terminating TLS. Without a trusted local CA and interception, Watchman sees only destination, port and (optionally) SNI. A code change cannot decrypt traffic without changing the trust and certificate deployment model. | Enable TLS interception with a locally trusted CA for the traffic class, or terminate TLS at a trusted egress gateway that forwards plaintext/structured metadata to Watchman. Certificate distribution and rotation must be managed. | CONNECT target scanning, SSRF floor, DNS pinning, dial-time rebinding check, SNI verification by default, port allowlist, destination policy, and all audit/evidence controls; inner decrypted requests are fully inspected when interception is enabled. | Encrypted request and response payloads, including secrets and prompt injection, pass without DLP or content inspection. Malicious traffic to an allowed host is visible only at destination/SNI/volume level. |
| L-03 | TLS interception requires enablement and local CA trust | Medium | Same trust problem as L-02; cannot be silently enabled without certificate deployment and client trust. | Managed local CA distribution/pinning or enterprise TLS-termination gateway. | Optional intercept mode with CA files and `passthrough_domains`; deploy docs and tests. | Operators who do not enable interception remain in L-02 residual risk. |
| L-04 | Streaming inspection has a bounded window and cannot retract forwarded events | Medium | Streaming protocols deliver data incrementally. Holding all data until end defeats streaming and increases memory/DoS risk. | Protocol-level streaming inspection with explicit buffering contract or end-to-end trusted termination; larger windows if bounded by policy. | Rolling cross-event window (default 512 bytes), event/total/event-count limits, partial-forward metadata and evidence, strip treated as block for streams. | Payload split beyond the window is not detected; events already forwarded before a later block are visible to the client. |
| L-05 | WebSocket binary frames can be uninspected when `allow_binary_frames: true` | Medium | The existing scanner is text/JSON based; parsing arbitrary binary formats safely requires per-format decoders and size budgets. | Format-aware binary scanning or policy requiring media decoding/protocol normalization. | Binary frames blocked by default (`allow_binary_frames: false`), frame size limits, UTF-8/JSON checks on text, connection teardown via registry. | With binary frames explicitly allowed, content is forwarded without DLP/prompt inspection. Keep the option off unless the application protocol is trusted. |
| L-06 | MCP upstream dialer permits private addresses | Low | MCP servers commonly run on localhost or a private network; blocking them by default breaks intended deployments. | Per-upstream explicit private-address mode or separate loopback/private network zones. | Upstream URL is scanned before the listener starts; non-overridable metadata/SSRF floor remains; pinned dialing is used by the runtime. | A compromised or malicious MCP upstream may reach private services reachable from the Watchman host, subject to the metadata floor. |
| L-07 | Pattern-based prompt-injection and DLP | Medium | Semantic injection detection needs a model/classifier and still has false positives/negatives; cannot provide a formal guarantee. | Layered defense with allowlists, least-privilege tools, approvals, and independent semantic classifier if required. | Bounded decoding, multi-view scanner, core immutable rules, DLP, canary tokens, entropy checks, approvals and kill switch. | Novel, encoded or paraphrased attacks can pass; false positives can cause alert fatigue. |
| L-08 | Remote evidence delivery is best-effort by default | Medium | The receiver controls storage; Watchman cannot prove retention or immutability. `fail_closed` delivery can block operations on network failures and availability is a policy choice. | Use remote sink with object lock/immutability, require acknowledgements/checkpoints, and set delivery policy `fail_closed` where required. | Persistent bounded queue, retries/backoff, idempotency, TLS and CA pinning options, cross-verification with signed checkpoints. | Records can be lost from the remote sink or not delivered during outages under `best_effort`; local evidence still exists unless locally destroyed. |
| L-09 | Remote evidence availability is not guaranteed | Medium | Watchman cannot force an external store to retain data or stay reachable. | Independent append-only/immutable destination with retention policy and monitoring. | Verification reports `INCOMPLETE` when remote evidence is missing and never upgrades a local `INVALID` chain. | Completeness and rollback claims depend on an independent copy that is actually preserved. |
| L-10 | Single evidence writer / single Kubernetes replica | Low | Local evidence files use one append lock/writer; multiple writers are unsafe. | Distributed evidence store or partitioned per-instance evidence with cross-instance aggregation. | `replicas: 1`, `Recreate` strategy, file lock, manifest and chain checks. | Pod restart or node loss interrupts availability; no horizontal scale-out for the same evidence stream. |
| L-11 | Kubernetes NetworkPolicy scope and IPv4 assumptions | Low | Policy behavior depends on the cluster CNI; Watchman cannot inspect or control CNI enforcement. | CNI with egress/FQDN policy or service-mesh egress gateway; dual-stack policy review. | Static deployment checks require NetworkPolicy, IPv4 default-deny egress, non-root, read-only root, seccomp. | Misconfigured CNI or allowed CIDRs can permit direct egress; named FQDN egress needs CNI support. |
| L-12 | Platform-specific behaviour differences | Low | Unix permissions, process groups and sandbox mechanisms do not exist identically on Windows/WASM. | Platform-specific enforcement (Windows ACL/firewall/job objects; WASM host policy) and per-platform test environments. | Unix owner/mode and symlink checks; Linux/macOS/Windows process supervision backends; WASM spawn refusal; documented limits. | On Windows/WASM some controls are weaker or unavailable; external ACL/firewall configuration is required. |
| L-13 | Admin/control plane token is a separate trust path | Low | Possession of the admin token grants control-plane actions by design; cannot eliminate credential compromise. | Short-lived scoped tokens, mTLS, or external identity/authorization service. | Disabled without token, constant-time token comparison, failed-auth rate limiting, strict request parsing, audit evidence, kill-switch emergency semantics. | Stolen token lets an attacker approve/contain/kill or change control state until token rotation. Treat as high-value credential. |
| L-14 | DNS servers and host overrides are trusted configuration | Low | Watchman must use operator-provided resolvers/overrides; a malicious resolver is outside its trust boundary. | DNSSEC-validating resolver or trusted internal DNS service with policy controls. | Custom resolver support, dial snapshot pinning, rebinding detection, metadata floor, strict config validation. | Malicious resolver can influence answers for allowed hosts within the pinning checks; misconfigured overrides weaken rebinding protection. |
| L-15 | Container/cluster runtime not executed in this audit | Informational | No Docker daemon or cluster was available in this environment; static checks cannot prove runtime enforcement. | Run `scripts/check-deployment-security.sh` plus container smoke and cluster NetworkPolicy tests in CI/target environment. | Static deployment checks, Dockerfile/compose/Kubernetes manifests, Docker-safe non-root/read-only defaults. | Runtime container break-out, CNI behavior, volume permissions and probes remain unverified until executed in the target environment. |

---

## 4. High-severity architectural records (required format)

### L-01 / F-07 — Direct subprocess and unproxied network bypass

- **Why it cannot be fixed safely:** Watchman does not have a kernel driver, packet filter, or network namespace hook. Any change limited to environment variables, DNS settings, or process arguments can be bypassed by opening a socket directly. Pretending otherwise would create a false security guarantee.
- **Architectural change that would be necessary:** Run untrusted child processes inside an isolated network namespace/container with default-deny egress and only the Watchman proxy reachable, or use a host firewall/network policy that permits egress only through Watchman. Platform implementations need explicit support for Linux network namespaces/nftables, macOS network restrictions, and Windows firewall/job controls.
- **Protection that currently exists:** `watchman exec` and MCP stdio child processes are supervised with kill switch, containment, process-tree teardown, environment sanitization, and OS resource limits. All traffic that does go through Watchman's fetch/forward/proxy/MCP/A2A/WS paths is inspected. Runtime output and docs state the boundary.
- **Residual risk:** A prompt-injected agent or malicious local process can bypass SSRF, DNS pinning, DLP, prompt-injection detection, policy and approval controls by using a direct socket in a child process. This remains High until network isolation is deployed around untrusted processes.

### L-02 — Opaque CONNECT/HTTPS without TLS interception

- **Why it cannot be fixed safely:** Decrypting TLS requires a trusted local CA and interception; enabling it silently or weakening TLS verification would break the host trust model and create a worse security failure. In default mode, Watchman only sees destination metadata.
- **Architectural change that would be necessary:** Enable TLS interception with managed local CA deployment for the traffic that needs payload inspection, or route traffic through a trusted TLS-terminating egress gateway that passes inspected requests/metadata to Watchman.
- **Protection that currently exists:** CONNECT destination/port checks, scanner SSRF metadata floor, DNS resolution snapshot and pinned dial, dial-time rebinding check, SNI verification enabled by default, port allowlist, policy/approval/kill-switch/evidence controls. With TLS interception enabled, decrypted requests and responses are inspected; `passthrough_domains` stay intentionally opaque.
- **Residual risk:** Without TLS interception, encrypted payloads bypass DLP, prompt-injection, and response-content controls. An allowed destination can receive secrets or serve malicious content invisibly. This remains High for deployments that need payload inspection on arbitrary HTTPS.

---

## 5. Files changed in this phase

- `internal/mcp/proxy_http.go` — listener Host/Origin/auth hardening, constant-time token comparison, target initialization, SSE suppression pass-through.
- `internal/mcp/inspect.go` — `EnsureTarget`, `targetHost`, host-scoped scanner and tool scan context.
- `internal/config/defaults.go` — default `fail_closed` evidence policy and enabled MCP input/tool scanning.
- `internal/config/load.go` — default-enabled MCP scanning for omitted YAML fields, preserving explicit `false`.
- `internal/config/validate.go` — non-loopback mediation listener warnings.
- `internal/cli/runtime/mcp.go`, `internal/cli/runtime/run.go` — non-loopback MCP listener token requirement, allowed-host flags, optional control warnings.
- Regression tests in `internal/mcp/phase9_2_remediation_test.go`, `internal/config/phase9_2_remediation_test.go`, `internal/cli/runtime/phase9_2_remediation_test.go`, `internal/cli/runtime/phase9_2_warning_test.go`; updated `internal/config/phase5_config_test.go`; added default failure-path subtest in `internal/enforce/phase5_integration_test.go`.
- Documentation: this report, `docs/threat-model.md`, `docs/known-limitations.md`, `docs/configuration.md`, `docs/security-model.md`, `docs/cli.md`, and a pointer in `docs/security/phase-9.1-security-audit.md`.
