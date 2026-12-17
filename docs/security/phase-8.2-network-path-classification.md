# Phase 8.2 — Network Path Classification Report

Date: 2026-12-17
Scope: WatchmanAI network egress inventory, Phase 8.1 audit verification, and Phase 8.2 registry baseline.
Implementation: `internal/egress` (`registry.go`, `check.go`, `callsites.go`).

## 1. Summary metrics

| Metric | Result |
|---|---:|
| Discovered network paths | 27 |
| Fully enforced | 14 |
| Partially enforced | 7 |
| Observed only | 0 |
| Unprotected | 3 |
| Unsupported | 3 |
| Enforcement gaps (control-level findings) | 71 |
| Tests added | 15 |
| Tests passed | 15 |

The 71 findings are 68 missing-control findings on 13 non-fully-enforced paths (7 partial + 3 unprotected + 3 unsupported) plus 3 cross-transport consistency findings (`http_egress` evidence, `http_egress` redirect safety, `sse` stream-boundary inspection). Findings are derived from control metadata, not from free-text notes.

## 2. Classification rules and honesty constraints

Status meanings:

| Status | Meaning |
|---|---|
| `FULLY_ENFORCED` | Every control required for the path's scope and capabilities is declared applied. This means the enforcement boundary exists in code and is covered by the enforcement path; it is not a host-level guarantee. |
| `PARTIALLY_ENFORCED` | At least one required control is missing and explicitly listed in `MissingControls()`. The path must name its enforcement components and gap notes. |
| `OBSERVED_ONLY` | Traffic is observed/logged but detection or decision enforcement is not applied. |
| `UNPROTECTED` | A reachable path exists and has no Watchman observation or enforcement. It cannot claim protection. |
| `UNSUPPORTED` | Watchman has no implementation/transport for this path and states why. It cannot claim protection. |
| `NOT_APPLICABLE` | Reserved for excluded paths. No built-in egress path is classified `NOT_APPLICABLE`. |

Scope requirements used by validation:

- `agent_network`: observed, destination policy, detection, prompt-injection, secret DLP, decision enforcement (ALLOW/WARN/BLOCK), evidence, session isolation, lifecycle cleanup; plus redirect safety, TLS verification, and stream-boundary inspection when the path has those capabilities.
- `agent_local`: observed, detection, prompt-injection, secret DLP, decision enforcement, evidence, session isolation, lifecycle cleanup (MCP stdio pipe; no network destination).
- `control_plane`: observed, destination policy, lifecycle cleanup, TLS verification when TLS is used, redirect safety when redirects are followed. Agent prompt-injection/DLP/decision controls are explicitly not applicable because payloads are Watchman-generated evidence/telemetry or operator admin requests.
- `process`: observed, destination policy, detection, prompt-injection, DLP, decision enforcement, evidence, session isolation, lifecycle; all required controls are missing because the path is outside Watchman mediation.

Important constraints:

1. **No proxy-based inference.** A path is not `FULLY_ENFORCED` because it traverses a proxy. Each control is checked against the actual code path.
2. **Metadata consistency is enforced.** `egress.Registry.Register` rejects duplicate IDs, invalid scopes/classifications, required controls marked `not_applicable`, non-required controls claiming to be applied, `FULLY_ENFORCED` with missing controls or no components, `PARTIALLY_ENFORCED` with no missing control or notes, and `UNPROTECTED`/`UNSUPPORTED` paths that claim observation or enforcement.
3. **Declared metadata, not runtime attestation.** Validation and call-site auditing detect contradictions and unregistered Go call sites. They do not dynamically prove that a later code change still preserves an existing control; the test suite and this registry must be updated together.
4. **Configuration preconditions.** Status describes the wired boundary when the path/feature is enabled and configured with the ordinary enforcement pipeline. Operators can disable optional features or choose WARN actions; core immutable DLP, SSRF floor, and decision/evidence invariants are not waived by the registry. WARN remains an enforced decision, not an accidental ALLOW.
5. **Host isolation is separate.** No status makes claims about OS-level network containment of arbitrary processes.

## 3. Discovered network paths

| ID | Transport / direction | Status | Applied controls / gaps |
|---|---|---|---|
| `cli.admin_client.http` | HTTP(S), outbound | `PARTIALLY_ENFORCED` | Lifecycle, TLS verification applied. Missing: observed, destination_policy, redirect_safety. CLI admin API client has scheme validation, bearer token file handling, 1 MiB response cap and 10 s timeout, but no SSRF/private-address guard, no explicit redirect policy, and no decision evidence. |
| `dns.encrypted_transport` | DoH/DoT, outbound | `UNSUPPORTED` | No built-in DoH/DoT client; delegates to system resolver. All required controls missing. |
| `dns.resolution` | System DNS, outbound | `PARTIALLY_ENFORCED` | Destination policy, detection (URL/hostname scanner), secret DLP on URL, decisions, session isolation, lifecycle apply. Missing: prompt_injection (DNS metadata is not prompt-scanned), evidence (individual resolution lookups are not separate evidence events). Resolver transport is OS-managed and not encrypted/inspected by Watchman. |
| `evidence.remote.delivery.https` | HTTPS background delivery, outbound | `FULLY_ENFORCED` | Bounded persistent queue/retries, lifecycle drain/close, SSRF-guarded SecureResolver endpoint, TLS verification without skip, same-origin redirect validation. Agent prompt/DLP controls not applicable to Watchman-generated evidence. |
| `evidence.remote.fetch.https` | HTTPS fetch, outbound | `FULLY_ENFORCED` | Guarded Endpoint validation, TLS verification, same-origin redirect restrictions, bounded body read and close. Agent content controls not applicable. |
| `http2.cleartext` | h2c, outbound | `UNSUPPORTED` | No h2c listener or upstream transport. All required controls missing. |
| `http3.quic` | HTTP/3/QUIC, outbound | `UNSUPPORTED` | No HTTP/3/QUIC listener, relay, or upstream transport. Direct QUIC from processes is covered as unmediated UDP. |
| `mcp.http.bridge.json` | HTTP(S) bilateral, bidirectional | `FULLY_ENFORCED` | Request/response inspection, prompt-injection, DLP, decisions/evidence, session isolation, pinned dialing, redirects disabled, close cleanup. |
| `mcp.http.bridge.sse` | SSE upstream stream, bidirectional | `PARTIALLY_ENFORCED` | Per-event inspection applies, but missing stream_boundary_inspection: no rolling window across adjacent SSE events (inconsistent with `proxy.sse.stream` and `mcp.http.listener.sse`). |
| `mcp.http.listener.json` | HTTP(S) listener JSON, inbound-outbound | `FULLY_ENFORCED` | Origin/token/session binding, header DLP, body limits/encoding, request/response inspection, evidence failure blocking, pinned upstream dialing, session cleanup. |
| `mcp.http.listener.sse` | HTTP(S) SSE listener streams, inbound-outbound | `FULLY_ENFORCED` | Rolling cross-event prompt-injection and DLP inspection, per-event JSON-RPC inspection, evidence, session tracking, ConnRegistry cleanup. |
| `mcp.stdio.pipe` | stdio IPC, local | `FULLY_ENFORCED` | Not network egress; full MCP message mediation, DLP, prompt-injection, evidence, session isolation and cleanup apply on the pipe. |
| `mcp.ws.bridge` | WebSocket, bidirectional | `FULLY_ENFORCED` | Reassembled text-frame inspection, binary rejection, DLP/prompt-injection, decisions/evidence, session/chain cleanup, pinned dialing, connection close. |
| `process.raw_tcp.direct` | Arbitrary TCP/TLS, outbound | `UNPROTECTED` | Direct sockets from MCP subprocesses/local processes bypass Watchman entirely. All required controls missing. |
| `process.raw_udp.direct` | Arbitrary UDP/QUIC/DNS, outbound | `UNPROTECTED` | Direct UDP including QUIC and DNS bypasses Watchman. All required controls missing. |
| `process.unix_socket.direct` | Unix domain sockets, local | `UNPROTECTED` | Watchman has no Unix socket mediation; local process sockets are unobserved. All required controls missing. |
| `proxy.connect.mitm` | HTTPS interception, inbound-outbound | `PARTIALLY_ENFORCED` | Full decrypted inner HTTP/WS/SSE inspection, evidence, session and lifecycle apply. Missing: redirect_safety (inner redirects returned unfollowed; Location target not pre-validated). |
| `proxy.connect.opaque` | CONNECT TLS/tunnel, inbound-outbound | `PARTIALLY_ENFORCED` | Destination/SNI/SSRF pinning, decisions/evidence, session and lifecycle apply. Missing: prompt_injection, secret_dlp (encrypted payload is not decrypted; enable MITM for content inspection). |
| `proxy.fetch.http` | HTTP(S) fetch, inbound-outbound | `PARTIALLY_ENFORCED` | URL/SSRF/pinning, request/response inspection, prompt/DLP, decisions, redirect validation, session/lifecycle apply. Missing: evidence — redirect-hop decisions are applied in `CheckRedirect` but not emitted as evidence, and final response host attribution uses the original target host. |
| `proxy.forward.http` | HTTP(S) forward, inbound-outbound | `PARTIALLY_ENFORCED` | Full request/response inspection, DLP/prompt-injection, evidence, session/lifecycle. Missing: redirect_safety — redirects are returned unfollowed and Location targets are not pre-scanned; enforcement relies on the client re-entering the proxy. |
| `proxy.http2.https_upstream` | HTTP/2 over TLS, outbound | `FULLY_ENFORCED` | ALPN HTTP/2 uses the same inspected HTTP pipelines and TLS verification; h2c and RFC 8441 WebSocket-over-H2 unsupported. |
| `proxy.sse.stream` | SSE forward/MITM stream, inbound-outbound | `FULLY_ENFORCED` | Event-by-event rolling inspection, partial-forwarded metadata, stream limits/timeouts, evidence, cleanup. Fetch SSE is buffered under fetch response limits, not a separate unmediated stream. |
| `proxy.websocket` | WebSocket, bidirectional | `FULLY_ENFORCED` | Handshake/request policy, compression stripping, bidirectional rolling inspection, binary rejection, evidence, session/close cleanup. |
| `telemetry.http.export` | HTTPS webhook/Splunk/Elastic, outbound | `FULLY_ENFORCED` | Async runner lifecycle, guarded Endpoint SSRF/TLS/redirect restrictions, response caps, connection close on exporter Close. Agent controls not applicable to Watchman-generated telemetry. |
| `telemetry.syslog.tcp` | Syslog TCP, outbound | `FULLY_ENFORCED` | Pinned/floor-blocked dialer, bounded timeout/deadline, connection close. Agent controls not applicable. |
| `telemetry.syslog.tls` | Syslog TLS, outbound | `FULLY_ENFORCED` | Pinned/floor-blocked dialer, TLS 1.2+ verification with ServerName/CA, bounded handshake/deadline, close. |
| `telemetry.syslog.udp` | Syslog UDP, outbound | `FULLY_ENFORCED` | Pinned/floor-blocked dialer, bounded timeout/deadline, close. Agent controls not applicable. |

## 4. Enforcement gap findings

Finding categories produced by `egress.Analyze`:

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
| **Total** | **71** |

Cross-transport consistency findings:

- `http_egress` group: `evidence` is applied on `proxy.forward.http` and `proxy.connect.mitm` but missing on `proxy.fetch.http`.
- `http_egress` group: `redirect_safety` is applied on `proxy.fetch.http` but missing on `proxy.forward.http` and `proxy.connect.mitm`.
- `sse` group: `stream_boundary_inspection` is applied on `proxy.sse.stream` and `mcp.http.listener.sse` but missing on `mcp.http.bridge.sse`.

These are visible findings, not failures hidden by classification prose.

## 5. Outbound call-site audit

`egress.CheckUntrackedCallSites` parses non-test Go files and detects outbound network-capable call sites, including `http.Client`, `http.Transport`, `http.DefaultTransport`, `http.NewRequest*`, `http.Get/Post`, HTTP `.Do` in files importing `net/http`, `net.Dialer`, `net.Dial*`, `net.DefaultResolver`, `Lookup*`, `tls.Dial*`/`tls.Client`, and WebSocket dialers. A file with such a call site must appear in at least one registered path's `CodePaths`.

The audit during Phase 8.2 found one real path absent from the earlier Phase 8.1 narrative: `internal/cli/runtime/admin_client.go` (CLI admin API client). It was added as `cli.admin_client.http` with its gaps explicit. `internal/scanner/core.go` was added to `dns.resolution` (it holds the default resolver wiring). After those updates:

- Repository call-site audit result: **0 untracked outbound call-site files**.
- Detector false positives such as `sync.Once.Do` in `internal/process/supervisor.go` were removed by restricting `.Do` detection to files importing `net/http`.

Limits of the call-site audit:

- It inspects Go source patterns only. It does not parse non-Go binaries, shell commands, dynamic plugins, child-process syscalls, or arbitrary MCP subprocess code; those are represented by the explicit `process.*` unprotected paths and require host/container egress controls.
- It detects files, not whether a new branch in an already tracked file bypasses enforcement; code review and tests remain required.
- Inbound listeners (`net.Listen` in proxy/MCP/admin/telemetry servers) are intentionally excluded from the egress registry.

## 6. Explicitly unsupported transports

- **h2c (cleartext HTTP/2):** no listener or upstream transport; plaintext HTTP uses HTTP/1.1.
- **HTTP/3 / QUIC:** no HTTP/3 listener, relay, or upstream transport; direct QUIC is unmediated UDP.
- **DoH / DoT:** no built-in encrypted DNS client; the OS resolver may use them transparently and out of Watchman's view.
- **WebSocket over HTTP/2 extended CONNECT (RFC 8441):** not implemented; WebSocket uses HTTP/1.1 upgrade through the proxy or MCP WS client.
- **Unix domain socket mediation:** not implemented; local process Unix sockets are unprotected.

## 7. Known limitations and review status

- The network boundary is application-level. MCP subprocesses and local processes can open TCP, UDP, QUIC, DNS, and Unix sockets directly; host/container egress isolation is required for those claims.
- TLS MITM (`proxy.connect.mitm`), WebSocket proxy, streaming inspection, MCP scanning, telemetry/evidence remote delivery, and optional detectors depend on configuration being enabled; the registry records the wired boundary, not live configuration attestation.
- The registry is curated metadata verified by unit/integration tests and the call-site audit; it is not a runtime self-attestation mechanism and could become stale if code changes without updating metadata/tests.
- No external independent security review was performed. These results are an internal review with local deterministic tests.
- Representative local integration tests cover proxy HTTP fetch/forward, MCP HTTP listener SSE, and evidence endpoint guard/TLS; the complete existing suite is the regression baseline for the remaining paths.

Because known partial, unprotected, and unsupported paths remain, Phase 8.2 is an honest inventory and enforcement-coverage improvement; it does not claim complete network-path coverage.
