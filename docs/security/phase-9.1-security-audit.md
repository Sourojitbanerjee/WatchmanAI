# Phase 9.1 — Final Watchman Security Audit

> Remediation status for the findings in this report is tracked in `docs/security/phase-9.2-remediation.md`. This audit record is kept as found; do not treat resolved items here as open without checking the Phase 9.2 matrix.

- Date: 2026-12-21
- Scope: current Watchman repository (`main`), all mediation, control, evidence, config, process and deployment paths.
- Method: static inspection only. Existing files were not modified. No build, test, container or cluster run was done for this audit.
- Severity scale: Critical, High, Medium, Low, Informational.

This report does not mark Phase 9 as complete. A report is not proof that the controls work in a deployment.

---

## 1. Architecture inventory

Watchman is a local security mediation layer. Agents send traffic through Watchman instead of reaching destinations directly. There is no kernel driver or firewall. Any process that does not route through Watchman is outside its control.

| Component | Location | Role |
|---|---|---|
| CLI / runtime | `cmd/watchman`, `internal/cli/runtime` | Starts listeners, loads config, owns process lifecycle, admin client, kill-switch commands |
| Config | `internal/config` | YAML parsing, defaults, validation, canonical policy hash, policy integrity, secure file checks |
| Scanner | `internal/scanner` | URL, SSRF, DNS, prompt injection, DLP, response, streaming detection |
| Enforce engine | `internal/enforce` | Decision precedence, reload, audit, admin API, approvals, containment, sessions |
| Decision | `internal/decision` | Verdict model (ALLOW, WARN, BLOCK, REQUIRE_APPROVAL, CONTAIN, KILL_SWITCH) and adapters |
| Fetch/forward proxy | `internal/proxy` | `/fetch`, HTTP forward proxy, CONNECT, SNI check, TLS interception, WebSocket, SSE |
| Network / destination | `internal/network`, `internal/destination` | DNS resolution, pinned dialing, SSRF floor, rebinding check, address policy |
| MCP / A2A | `internal/mcp` | JSON-RPC framing, stdio/HTTP/WS proxies, tool poisoning and drift, tool policy, sessions, A2A cards |
| Approval | `internal/approval` | Single-use, bound, expiring approvals with atomic state |
| Kill switch / containment | `internal/killswitch`, `internal/containment` | Global and scoped deny, connection registry, airlock tiers |
| Evidence | `internal/receipt`, `internal/signing`, `internal/flightrecorder`, `internal/evidence`, `internal/evidence/remote` | Signed receipts, hash chaining, local verification, remote delivery and cross-verification |
| Subprocess | `internal/process` | Supervised child process, sandbox and OS limits, platform backends |
| File and protocol helpers | `internal/protocol`, `internal/securefile`, `internal/filescan`, `internal/telemetry`, `internal/rules`, `internal/skillscan` | HTTP framing checks, safe file open/read, scan, metrics/export, signed rule bundles |
| Deployment | `Dockerfile`, `compose.yaml`, `deploy/kubernetes`, `scripts` | Non-root containers, read-only root, NetworkPolicy, single-replica evidence writer |

Data flow: agent → Watchman listener (fetch, forward proxy, MCP bridge, `exec`) → scanner + policy + approvals/kill switch → Watchman-originated outbound connection (pinned dial) → response scan and redaction → agent. Evidence is written locally, signed, and optionally forwarded to a remote sink.

---

## 2. Attack-surface inventory

| Surface | Entry point | Reachable by | Default exposure |
|---|---|---|---|
| Fetch endpoint | `fetch_proxy.listen` (default `127.0.0.1:8888`) | Local agent processes; non-loopback if configured | Loopback |
| Forward proxy / CONNECT | `forward_proxy.listen` (disabled by default) | Local or network clients when enabled | Disabled |
| WebSocket proxy | `websocket_proxy.enabled` (disabled by default) | Clients through proxy | Disabled |
| TLS interception | `tls_interception.enabled` (disabled by default) | Clients that trust local CA | Disabled |
| MCP HTTP reverse proxy | `watchman mcp proxy --listen` | Local or network MCP clients | Off unless started; bearer token optional; origin allow-list optional |
| MCP stdio bridge | `watchman mcp proxy -- <cmd>` / `--upstream` | Parent agent via stdio | Off unless started |
| MCP WebSocket bridge | `--upstream ws(s)://` | Parent agent | Off unless started |
| Admin API | `--admin-listen` / `kill_switch.listen` | Operator | Disabled unless token is set; token required |
| Metrics | `metrics_listen` | Scraper | Disabled; non-loopback needs token file and `metrics_allow_remote` |
| Telemetry exporters | `emit.*` webhooks/syslog/Splunk/Elastic | Outbound from Watchman | Disabled |
| Remote evidence sink | `evidence.remote.sinks` | Outbound from Watchman | Disabled |
| Rule bundles | `rules` package/bundle loader | Operator-installed files | Local files; signature checks |
| Supervised subprocess | `watchman exec -- <cmd>` | Parent agent | Opt-in; child network not mediated |
| Config and state files | YAML config, token files, key files, approval state, evidence queue | Local filesystem | Owner/mode and symlink checks |
| Container / Kubernetes | Image, compose, manifests | Cluster/container runtime | Hardened template, single replica |

Important trust boundaries: agent ↔ Watchman (agent is untrusted), Watchman ↔ upstream destination (upstream is untrusted), Watchman ↔ local config/evidence files (local attacker with file access is partially trusted), operator ↔ admin API (operator is trusted).

---

## 3. Threat model

Assumed attacker capabilities:
- Controls agent prompts, tool inputs, tool arguments, MCP/A2A messages and URLs.
- Controls remote servers, responses, SSE streams, tool descriptions, Agent Cards and DNS answers.
- May attempt prompt injection, data exfiltration, SSRF, DNS rebinding, request smuggling, tool poisoning, approval replay, evidence manipulation, resource exhaustion.
- Local non-root user may try to tamper with config, token or evidence files through symlinks or permissive modes.

Assets to protect:
- Host, local network and cloud metadata.
- Secrets and sensitive data (DLP, canary tokens, seed phrases).
- Policy integrity and enforcement decisions.
- Approval and kill-switch state.
- Evidence chain, signatures, completeness and remote copies.
- Availability of Watchman itself.

Key threats and current treatment:
| Threat | Treatment |
|---|---|
| SSRF / metadata access | URL scan, address classification, pinned dial, dial-time peer check, non-overridable floor |
| DNS rebinding / TOCTOU | Scan snapshot, pinned address, dial-time rebind and metadata validation |
| Prompt injection | Pattern/rule detection in inputs and responses; MCP input scanning is opt-in |
| Data exfiltration | DLP, canary tokens, entropy/URL checks, request and response scanning, redaction |
| Tool poisoning / drift | Tool description scan, baseline drift, quarantine, session tool binding (opt-in) |
| Approval replay / substitution | Single-use records, binding digest, TTL, atomic state, policy-change invalidation |
| Evidence tampering | Hash chain, Ed25519 receipts/checkpoints, strict verifier, signer pinning, remote cross-check |
| Config tampering | Owner/mode checks, symlink rejection, policy integrity hash, signed rule bundles |
| Resource exhaustion | Body/line/event/stream caps, queue caps, connection caps, timeouts, bounded metrics labels |
| Fail-open bypass | Fail-closed defaults for SSRF and parse errors; but see F-04 and F-05 defaults below |

---

## 4. Network-path enforcement matrix

Mediation levels: **Full** = Watchman sees and enforces on the payload; **Partial** = Watchman checks destination/metadata or only part of the payload; **None** = Watchman cannot mediate.

| Path | Mediation | What Watchman enforces | Limit / note |
|---|---|---|---|
| Fetch `/fetch` HTTP and HTTPS | Full | URL and headers, SSRF/DNS/rebind, injected request headers, request body scan, response scan, DLP, streaming caps | HTTPS is initiated by Watchman, so payload is visible |
| Forward proxy plain HTTP | Full | Request line, headers, framing, request and response scans, DLP | Protocol guard rejects ambiguous framing |
| CONNECT HTTPS, TLS interception off (default) | Partial | CONNECT target host/port, scan snapshot, pinned dial, SSRF/rebind; SNI binding when enabled | Encrypted payload is opaque; no prompt/DLP inspection |
| CONNECT HTTPS, TLS interception on | Full | Decrypted request/response scan, DLP, policy | Domains in `passthrough_domains` stay opaque; local CA must be trusted |
| WebSocket mediated proxy | Partial | Handshake/Origin policy, text frames scanned, binary frames blocked by default, message/connection limits | With `allow_binary_frames: true`, binary payload is forwarded without content inspection |
| MCP over stdio (child subprocess) | Partial | JSON-RPC framing, request and response inspection, tool scan/policy when enabled, kill switch, evidence | Child process has direct OS network access; only stdio traffic goes through Watchman |
| MCP stdio bridge to upstream HTTP/SSE | Full for payload | Upstream URL scan and pinned dial, JSON/SSE event inspection, cross-event rolling window | Private addresses allowed for MCP upstream dialer; window and total caps apply |
| MCP HTTP reverse proxy (`--listen`) | Full for payload | Protocol, Origin (when configured), optional bearer token, headers, request/response, SSE, approvals, kill switch | No token or Host check by default (see F-01) |
| MCP WebSocket bridge (`--upstream ws(s)://`) | Partial | JSON-RPC framing and text frame inspection | Binary frame handling depends on config |
| A2A messages through MCP proxy | Partial / config-gated | JSON-RPC method recognition, card and payload scanners when enabled | Enforcement strength depends on enabled scanning config |
| DNS for mediated proxy paths | Full | Watchman resolver, overrides, scan snapshot, pinned peer validation, rebind check | Only for connections Watchman dials itself |
| Raw TCP/UDP from supervised `exec` child or any other local process | None | Process-level kill switch, containment and OS sandbox limits only | No network namespace, firewall or egress proxy; direct subprocess network bypass |
| Unproxied host processes / browsers / apps | None | None | Must be routed through Watchman by deployment design |
| Watchman telemetry and remote evidence (outbound) | Partial (destination only) | HTTPS validation, CA file, URL checks, SSRF guard for remote endpoint, no credentials in URL | Payload is Watchman telemetry/evidence; not content-inspected |
| Admin API | Full control plane | Bearer token (hashed constant-time compare), rate limiting, strict JSON, request validation | Disabled until token is set |

---

## 5. Security-control coverage matrix

Status: **Yes** = control exists and is on by default where applicable; **Partial** = exists with config gate or coverage gap; **No** = absent.

| Control area | Status | Evidence and notes |
|---|---|---|
| SSRF and metadata protection | Yes | `internal/network`, `internal/destination`, `internal/scanner`; fail-closed default; dial-time floor |
| DNS rebinding protection | Yes | Scan snapshot, pinned dial, peer address check (`internal/network/dial.go:162`, `internal/proxy/dialer.go:268`) |
| HTTP framing / smuggling defense | Yes | `internal/protocol/httpguard.go` rejects ambiguous framing, duplicate headers, unsupported upgrades, Host mismatch |
| Prompt-injection detection | Yes / Partial | Scanner patterns active; MCP input scanning is off by default (`defaults.go:128-131`) |
| DLP and redaction | Yes | Request/response/DLP scanning defaults on; redaction of fields and logs; bounded decode budgets |
| URL and entropy detection | Yes | URL scanner, blocklist, entropy thresholds, exclusions |
| Policy enforcement | Yes | Enforce engine, precedence, immutable blocks for SSRF/metadata/parse errors |
| Approvals | Yes | Single-use, bound digest, TTL, atomic 0600 state, reload invalidation, policy hash binding |
| Kill switch / containment | Yes | Global and scoped deny, connection registry, airlock tiers, admin/signal triggers |
| Evidence signing | Yes | Ed25519 receipts/checkpoints, hash chain, signer fingerprints |
| Evidence verification | Yes | Strict verifier escalates invalid/unsigned/untrusted; never upgrades local INVALID to VALID |
| Remote evidence delivery | Partial | TLS guard, CA pin option, bounded queue, retry/backoff; default delivery policy `best_effort` |
| Evidence failure handling | Partial | Local fail policy defaults to `warn` (F-04); Kubernetes/Docker examples use `fail_closed` |
| Config parsing and validation | Yes | Strict YAML, schema checks, bounds, token-file source rules, canonical policy hash |
| Filesystem and symlink protection | Yes | `securefile` safe open with symlink rejection and permission checks; evidence verifier rejects symlinks and unsafe modes |
| Rule bundle integrity | Yes | Signed bundles, embedded keyring, signer pinning, unsigned denied by default |
| Subprocess supervision | Partial | Sandbox, core-dump and env controls, process tree kill; no egress mediation |
| Resource limits | Yes | Body/header/event/stream sizes, event counts, connection limits, queue depths, timeouts, metric cardinality caps |
| Concurrency | Partial | Atomic policy snapshots and update mutexes; one inspector compatibility path reads fields outside the snapshot (F-03) |
| MCP tool policy and poisoning | Partial | Full pipeline exists but off by default (`defaults.go:133-140`) |
| Deployment hardening | Yes | Non-root UID, read-only root, capability drop, seccomp, NetworkPolicy, single replica, security check script |
| Platform behaviour | Partial | Unix file protections and process supervisors vary by OS; Windows/WASM limits are documented |

---

## 6. Confirmed vulnerabilities

Only issues with direct code evidence are listed. Conditions are stated. Issues without a reachable code path are in section 7.

### F-01 — MCP HTTP listener accepts unauthenticated calls and does not bind Host for DNS rebinding
- Severity: **Medium**
- Location: `internal/cli/runtime/mcp.go:431-476`, `internal/mcp/proxy_http.go:345-361`, `internal/protocol/httpguard.go:116-153`
- Evidence:
  - `--auth-token-file` is optional. `RequireAuthToken` is empty when the flag is not set and the auth check is skipped.
  - Origin allow-list check runs only when `len(h.origins) > 0`, and only when the request has a non-empty `Origin` header.
  - `ValidateRequest` checks Host syntax and consistency with the absolute target, but it does not check that Host matches the listener address or an allowed host list.
- Impact: If an operator starts `watchman mcp proxy --listen 127.0.0.1:PORT --upstream URL` without a token, any local process can call it. A browser page on another origin can also reach a loopback listener through DNS rebinding, because the Host header is not checked and no Origin is enforced. This allows the page to drive MCP tool calls through the proxy.
- Preconditions: listener started without `--auth-token-file`; no origin restriction (or a browser request path that bypasses Origin policy).
- Fix direction: require a token for non-loopback binds and warn or require token on loopback; reject requests whose Host is not the bind address or an explicit allow-list; enforce Origin policy on all browser-reachable methods.

### F-02 — MCP HTTP bearer token comparison is not constant-time
- Severity: **Low**
- Location: `internal/mcp/proxy_http.go:356-360`
- Evidence: `if got != h.authToken` compares the presented bearer token with a normal string compare. The admin API uses `subtle.ConstantTimeCompare` over SHA-256 digests (`internal/enforce/admin_api.go:138`) and the metrics endpoint uses `subtle.ConstantTimeCompare` (`internal/telemetry/telemetry.go`).
- Impact: a timing side channel can leak token prefix bytes in theory. Practical exploitation over HTTP is hard, but the code differs from the hardened pattern used elsewhere.
- Precondition: MCP listener with `--auth-token-file`.
- Fix direction: use the same digest plus constant-time compare helper as the admin API.

### F-03 — MCP HTTP host context is empty by default and SSE cross-event scanning drops configured suppressions
- Severity: **Low**
- Location: `internal/mcp/inspect.go:155-175`, `internal/mcp/proxy_http.go:243-253, 724-730`
- Evidence:
  - `Inspector.Target` is set only by `EnablePersistentBaseline`. That function returns early unless `mcp_tool_scanning.persist_baseline` is true. Default `Target` is empty.
  - `proxy_http.go:244` and `:725` use `ins.Target` as the host passed to response scanning and DLP.
  - `proxy_http.go:729` calls `ScanResponseWithSuppress(sseCtx, combined, host, nil)`, while the non-streaming path at `:246` passes `cfg.Suppress`.
- Impact: Host-scoped DLP exemptions and response-scan suppressions can behave differently in MCP HTTP and SSE paths than in the normal response path. Cross-event SSE detection ignores `suppress` entries. The direction is mostly stricter (more blocking), but policy is inconsistent and can cause unexpected blocks or alert noise.
- Fix direction: use the upstream target host consistently for MCP HTTP paths; pass the active config suppress list to the SSE cross-event scan, or explicitly document why it is omitted.

### F-04 — Evidence failure policy defaults to fail-open (`warn`)
- Severity: **Medium**
- Location: `internal/config/defaults.go:238-246`, checked in `scripts/check-deployment-security.sh`
- Evidence: default `evidence.fail_policy` is `warn`. Kubernetes ConfigMap and Docker example set `fail_closed`, and the deployment check script asserts that. `evidence.verification_required` default is `false`.
- Impact: when Watchman cannot persist or fsync evidence (disk full, permission error, I/O error), the default configuration warns and continues to allow the action. A local attacker who can fill or break the evidence disk can suppress the audit trail for allowed actions. The shipped deployment examples are safer than the code default.
- Fix direction: make `fail_closed` the default, or reject a security-sensitive config that leaves evidence enabled with `warn` unless explicitly acknowledged.

### F-05 — MCP-specific enforcement is disabled by default
- Severity: **Medium**
- Location: `internal/config/defaults.go:128-149`
- Evidence: defaults are `mcp_input_scanning.enabled: false`, `mcp_tool_scanning.enabled: false`, `mcp_tool_policy.enabled: false`, `mcp_session_binding.enabled: false`, `tool_chain_detection.enabled: false`.
- Impact: a deployment that runs the MCP proxy with default config does not enable MCP inbound input scanning, tool poisoning/drift detection, tool policy rules, session tool binding, or tool-chain detection. Only controls enabled outside those blocks apply. Users who assume "MCP proxy" means "MCP tool security is on" are exposed to tool poisoning and cross-tool attack chains.
- Fix direction: either enable the safe baseline by default for the MCP proxy, or have the runtime print a clear warning when MCP mediation starts with these controls disabled. Document this in the MCP setup guide.

### F-06 — Mediation listeners have no exposure validation
- Severity: **Low**
- Location: `internal/config/validate.go:810-822`, `internal/cli/runtime/run.go:183-261`, `internal/config/validate_telemetry.go:60-76`
- Evidence: only the admin listener requires a token (`run.go:137`) and metrics binding is restricted (loopback or token plus `metrics_allow_remote`). `validateListenAddr` only checks `host:port`. Non-loopback `fetch_proxy.listen`, `forward_proxy.listen`, `websocket_proxy.listen` and MCP `--listen` are accepted without auth or explicit remote opt-in.
- Impact: an operator can expose unauthenticated mediation listeners to other hosts by changing a listen string, with no validation warning. The proxy has no client authentication by design.
- Precondition: operator configures a non-loopback listen address.
- Fix direction: add a warning or explicit `allow_remote` flag for non-loopback mediation listeners, or reject non-loopback binds without explicit acknowledgement.

### F-07 — Supervised child processes bypass network mediation
- Severity: **High** (architectural; see section 7)
- Location: `internal/cli/runtime/exec_cmd.go`, `internal/process`
- Evidence: `watchman exec` enforces kill switch, containment and OS-level process limits. Child network sockets are not redirected, filtered or monitored. `watchman mcp proxy -- <cmd>` mediates only stdio JSON-RPC.
- Impact: a prompt-injected agent can start a child process that opens sockets directly to any destination, bypassing SSRF, DNS pinning, proxy policy, DLP and response inspection. This is the largest gap in Watchman's mediation guarantee. It is documented as a limitation, and it is confirmed here as a real path.
- Fix direction: document as a hard deployment boundary; if stronger isolation is required, run untrusted subprocesses in a network namespace with an egress proxy or firewall forced to Watchman.

---

## 7. Architectural limitations

These are design boundaries, not code defects. Each is confirmed by code or existing project documentation. Severity shows the risk if the limitation is not compensated in deployment.

| ID | Limitation | Severity | Evidence / effect |
|---|---|---|---|
| L-01 | Direct network bypass by subprocesses and unproxied processes | High | No kernel enforcement. Only traffic routed through Watchman is inspected. `exec` and MCP stdio children can use the network directly |
| L-02 | Opaque HTTPS via CONNECT without TLS interception | High | Default mode validates destination and SNI only. Payload content is not inspected |
| L-03 | TLS interception must be enabled and the local CA must be trusted | Medium | Without it, HTTPS body, prompt and DLP controls do not apply |
| L-04 | Streaming inspection has a bounded window | Medium | Default `streaming_inspection.window_bytes` is 512. A secret split across events beyond the window is not detected. Early SSE events are forwarded before a later event is blocked (`partial_forwarded` metadata) |
| L-05 | WebSocket binary frames can be uninspected | Medium | `websocket_proxy.allow_binary_frames: true` forwards binary frames without content inspection; default `false` blocks them |
| L-06 | MCP upstream dialer permits private addresses | Low | `internal/mcp/transport/httpclient.go:80-82` uses `AddressPolicy{AllowPrivate: true}` because MCP servers are often local/private. The metadata floor still applies; upstream URL is scanned before start |
| L-07 | Pattern-based prompt injection and DLP | Medium | Detection is heuristic. Encoded, split, paraphrased or novel injections can pass. Decode budgets bound cost |
| L-08 | Evidence remote delivery is best-effort by default | Medium | Default delivery policy is `best_effort`; remote retention and tamper resistance depend on the destination. `verification_required` defaults to false |
| L-09 | Remote evidence availability is not guaranteed | Medium | Verification reports incomplete when remote evidence cannot be retrieved; it cannot force the remote store to keep data |
| L-10 | Single evidence writer and single replica | Low | Kubernetes uses `replicas: 1` and `Recreate` because evidence files have one writer. Availability depends on restart |
| L-11 | Kubernetes NetworkPolicy limits | Low | Static check requires IPv4-only NetworkPolicy; enforcement depends on the CNI plugin. Only cluster-level egress control, not per-payload |
| L-12 | Platform differences | Low | Unix file ownership/mode and process controls differ from Windows; Windows/WASM modes have weaker controls (documented in `docs/known-limitations.md`) |
| L-13 | Admin/control plane is a separate trust path | Low | The admin API and kill-switch token protect control actions; stealing the token gives control-plane access. Rate limiting and constant-time check reduce abuse |
| L-14 | DNS servers and host overrides are trusted config | Low | `dns.servers` and `dns.host_overrides` are operator-controlled trust anchors. Misconfiguration removes rebinding protection for those names |
| L-15 | Container runtime not executed in this audit | Informational | Docker daemon was not available in the earlier verification environment. Container and Kubernetes behaviour is checked statically by `scripts/check-deployment-security.sh`, not by a live cluster run |

---

## 8. Missing tests

The following test gaps were found by inspecting the test tree. Some focused tests may exist under different names; these are the gaps not located.

| ID | Missing test | Why it matters |
|---|---|---|
| T-01 | MCP `--listen` DNS rebinding and Host mismatch test | Confirms F-01 fix: request with attacker Host or Origin on loopback listener |
| T-02 | MCP listener auth token timing-safe test / helper parity test | Confirms F-02 fix and prevents regression |
| T-03 | MCP HTTP and SSE host-context and suppress parity test | Confirms F-03; same config, same decision on single response and SSE |
| T-04 | Default config security posture test | Asserts evidence fail policy and MCP control defaults do not silently weaken (F-04, F-05) |
| T-05 | Non-loopback listener validation test for fetch/forward/WS/MCP listeners | Confirms F-06 behavior and warning path |
| T-06 | Concurrent hot reload and in-flight MCP request under `-race` | Covers exported Inspector fields, `effectiveConfig`, baseline and adapter swap |
| T-07 | Approval consume race, expiry boundary, replay after reload and state reload | Covers TOCTOU between approval check and action execution |
| T-08 | Kill switch and containment during active SSE, WebSocket and MCP HTTP stream | Verifies streams stop promptly and evidence records the partial delivery |
| T-09 | Symlink swap between config stat/open and between evidence verify reads | Confirms TOCTOU protection under real filesystem race |
| T-10 | Evidence `fail_policy: warn` path and `fail_closed` path with unwritable/disk-full evidence | Confirms F-04 behavior and evidence durability |
| T-11 | Remote evidence unavailable, rollback, replay and partial queue drain | Confirms completeness and rollback detection end to end |
| T-12 | WebSocket binary frames with `allow_binary_frames: true` | Documents and verifies content-inspection boundary |
| T-13 | MCP transport SSRF/rebinding with private and metadata addresses | Confirms L-06 floor behavior in each MCP transport (HTTP, SSE, WS) |
| T-14 | Windows process and file-permission behavior tests | Confirms platform-specific controls and documented limits |
| T-15 | Resource exhaustion: max events, max total bytes, max concurrent connections, oversized nested JSON | Confirms bounded behaviour and block-after-partial-forward semantics |
| T-16 | Subprocess direct network bypass documentation/detection test | Confirms sandbox does not claim egress restriction and warns users |

---

## 9. Prioritised remediation plan

### P0 — Before any Phase 9 completion claim
1. **Close F-01:** require auth for MCP HTTP listener on non-loopback binds; enforce Host allow-list and Origin checks for browser-reachable requests. Add T-01.
2. **Fix F-04:** change evidence fail policy default to `fail_closed`, or require explicit acknowledgement of `warn`; add T-10.
3. **Define the subprocess boundary (F-07 / L-01):** state clearly in runtime help, config validation and docs that `exec` and MCP stdio children are not network-mediated. Recommend network namespace or host firewall isolation for untrusted children. Add T-16.

### P1 — High value, low risk
4. **Fix F-02:** replace string compare with SHA-256 digest plus `subtle.ConstantTimeCompare`; reuse admin helper; add T-02.
5. **Fix F-03:** set MCP HTTP target/host context consistently; pass active suppress list to SSE cross-event scan; add T-03.
6. **Address F-05:** enable a documented safe baseline or emit a startup warning when MCP input/tool scanning, tool policy, session binding and chain detection are off; add T-04.
7. **Address F-06:** warn or require opt-in for non-loopback mediation listeners; add T-05.
8. **Strengthen TLS/HTTPS posture (L-02, L-03):** make TLS interception or explicit "opaque-only" acknowledgement part of high-security deployment guidance.

### P2 — Coverage and assurance
9. **Add concurrency and TOCTOU tests (T-06, T-07, T-09)** under `-race`; fix any field read outside the atomic snapshot.
10. **Add kill-switch mid-stream tests (T-08)** for SSE, WebSocket and MCP HTTP.
11. **Add remote evidence resilience tests (T-11)** for unavailable, tampered, rolled back and partial delivery.
12. **Add resource-limit tests (T-15)** for all stream and framing caps.
13. **Add MCP transport SSRF/rebinding tests (T-13)** and WebSocket binary boundary test (T-12).
14. **Document streaming limits (L-04)** with concrete examples of split-event risk and partial-forward behaviour.

### P3 — Hardening and operations
15. **Review MCP private-address allowance (L-06)** and add per-upstream opt-in or warning when a private MCP target is used.
16. **Add Windows/platform tests (T-14)** and review platform-specific limitation text.
17. **Validate deployment posture in a live cluster** (L-15): run NetworkPolicy tests on the target CNI and run `scripts/check-deployment-security.sh` in CI.
18. **Review remote evidence retention and verification requirements (L-08, L-09):** require independent signed checkpoints and consider making `verification_required` default true for high-assurance deployments.
19. **Re-run the full assurance set** (unit, race, fuzz, security scripts, deployment check) after remediation.

---

## Audit conclusion

Watchman has strong, layered controls on the paths it mediates: pinned DNS dialing and rebinding checks, strict HTTP framing, fail-closed SSRF handling, signed and chained evidence, single-use bound approvals, bounded resource limits, and hardened container/Kubernetes defaults.

The confirmed findings are mostly configuration-default and hardening issues (F-01 to F-06), plus the large documented boundary that subprocess and unproxied network traffic is not mediated (F-07 / L-01). The evidence failure default (`warn`) and MCP controls disabled by default are the two defaults most likely to give operators a false sense of protection.

Phase 9 is **not** declared complete by this report. Completion requires the P0 remediation, targeted tests, and a fresh verification run in the target deployment environment.
