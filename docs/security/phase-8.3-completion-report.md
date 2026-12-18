# Phase 8.3 — Completion Report

**Date:** 2026-12-18
**Baseline Commit:** `382e365` (Phase 8.2 Network Path Inventory and Registry)

---

## 1. Required Metrics

| Metric | Actual result |
|---|---|
| Network paths inventoried | 27 |
| Fully enforced paths | 18 |
| Enforcement gaps closed | 9 (`71 -> 62`) |
| Remaining gaps | 62 (across 3 partial, 3 unprotected, 3 unsupported paths) |
| Destination authorization tests | 6 new Phase 8.3 functions (+ existing Phase 2–8.2 SSRF/destination suites) |
| Adversarial tests added | 11 new test functions across `cli/runtime`, `mcp`, `proxy`, and `scanner` |
| Tests passed | Full `go test -count=1 ./...` + `go test -race -count=1 ./...` (0 failures) |
| Race tests | PASS (`go test -race -count=1 ./...` — all packages `ok`) |
| Cross-platform builds | PASS (`linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/amd64`, `darwin/arm64`) |

---

## 2. Enforcement Gaps Closed

Building on Phase 8.1 and Phase 8.2 (`docs/security/phase-8.2-network-path-classification.md`), Phase 8.3 promoted **4** previously `PARTIALLY_ENFORCED` paths to `FULLY_ENFORCED`, hardened **2** additional paths, and eliminated all **3** cross-transport consistency findings (`inconsistent_enforcement_across_transports` = 0):

1. **`proxy.fetch.http` (`PARTIALLY_ENFORCED` -> `FULLY_ENFORCED`):**
   - `internal/proxy/proxy.go` (`handleFetch`) now validates every redirect hop via `validateRedirectURL` / `validateRedirectDestination` (blocking unsupported schemes, userinfo, HTTPS-to-HTTP downgrade, and cross-origin credential forwarding), scans every redirect URL via `Scanner.Scan` + `applyAdapter`, and emits per-hop `fetch_redirect` decision evidence (failing closed with `blockreason.EvidenceFailure` if evidence persistence fails).
   - Final response inspection and evidence are attributed to the actual final URL (`resp.Request.URL`) rather than the initial target URL.
   - Idle connections are closed after each fetch (`defer tr.CloseIdleConnections()`), and environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`) are disabled (`Proxy: nil`).

2. **`proxy.forward.http` and `proxy.connect.mitm` (`PARTIALLY_ENFORCED` -> `FULLY_ENFORCED`):**
   - `internal/proxy/forward.go` pre-validates 3xx `Location` targets before returning unfollowed redirects downstream: resolves relative `Location` headers against the request URL, enforces scheme/userinfo/HTTPS-to-HTTP downgrade rules, scans the resolved target URL with `Scanner.Scan` + `applyAdapter`, emits `forward_redirect_target` evidence, and fails closed if blocked or if durable evidence recording fails.
   - Transports in `internal/proxy/proxy.go` and `internal/proxy/forward.go` disable environment proxy chaining (`Proxy: nil` unless explicitly overridden in tests).

3. **`mcp.http.bridge.sse` (`PARTIALLY_ENFORCED` -> `FULLY_ENFORCED`):**
   - `internal/mcp/proxy_http.go` (`RunHTTPBridge`, `inspectBridgeSSECrossEvent`) now maintains a bounded `httpstream.RollingWindow` across adjacent SSE events and runs `ScanResponseWithSuppress` and inbound `ScanTextForDLP` (failing closed `strip -> block` across event boundaries) before per-event inspection or forwarding, recording `mcp_bridge_sse_cross_event` evidence with `partial_forwarded` metadata.

4. **`cli.admin_client.http` (Hardened; `destination_policy` & `redirect_safety` closed):**
   - `internal/cli/runtime/admin_client.go` (`resolveAdminClient`, `doJSON`) dials through `network.NewPinnedDialer` with `AddressPolicy{AllowPrivate: true}` (permitting private operator endpoints while rejecting cloud metadata, link-local, multicast, unspecified, and zone-scoped addresses), sets `Proxy: nil`, enforces TLS 1.2+, and rejects HTTP redirects. (Remains `PARTIALLY_ENFORCED` solely due to `observed: false` because CLI operator admin calls do not emit runtime flight-recorder evidence.)

5. **`dns.resolution` / `internal/scanner/url.go`:**
   - `Scanner.checkSSRF` now applies `network.IsInternalIP` to every resolved A/AAAA answer (unless explicitly IP-allowlisted), ensuring literal-IP and DNS-resolved IPv4/IPv6 special-purpose range enforcement is consistent.

6. **`internal/mcp/transport/httpclient.go`:**
   - Hardened `NewPinnedHTTPClient` transport behavior (`Proxy: nil`, TLS 1.2+, redirects disabled) to prevent alternate proxy chaining or redirect bypasses.

---

## 3. Adversarial Tests Added (11 New Test Functions)

- **`internal/cli/runtime/phase8_3_test.go` (1):**
  - `TestAdminClientAllowsLoopbackButBlocksMetadataAndRedirects`
- **`internal/mcp/phase8_3_test.go` (1):**
  - `TestHTTPBridgeSSECrossEventBlockedAndEvidenced`
- **`internal/proxy/phase8_3_test.go` (7):**
  - `TestFetchCrossOriginRedirectEvidenceAndFinalAttribution`
  - `TestFetchRedirectToMetadataBlockedBeforeDial`
  - `TestFetchRedirectEvidenceFailureFailsClosed`
  - `TestForwardRedirectTargetPrevalidated`
  - `TestConnectMetadataDestinationManipulationBlocked`
  - `TestFetchIgnoresEnvironmentProxy`
  - `TestFetchUpstreamFailureFailsClosedWithoutHang`
- **`internal/scanner/phase8_3_test.go` (2):**
  - `TestResolvedSpecialPurposeIPv4AndIPv6BlockedConsistently`
  - `TestResolverRebindingSimulationBlocked`

All 11 new tests run against local `httptest` / TCP fixtures and deterministic stub resolvers alongside existing Phase 2–8.2 WebSocket, SSE, cancellation, concurrency, and fail-closed evidence tests (`internal/proxy/phase7c_integration_test.go`, `internal/egress/integration_test.go`).

---

## 4. Remaining Gaps & Honest Scope

62 control-level findings remain visible in `egress.Analyze(Builtin())`:
- **3 `PARTIALLY_ENFORCED` paths:**
  - `cli.admin_client.http`: missing `observed` (CLI-invoked admin calls do not write flight-recorder receipts).
  - `dns.resolution`: missing `prompt_injection` and per-lookup `evidence` (OS resolver transport is outside Watchman's wire control).
  - `proxy.connect.opaque`: missing `prompt_injection` and `secret_dlp` (opaque TLS tunnels cannot be content-inspected unless TLS MITM is enabled).
- **3 `UNPROTECTED` paths:** `process.raw_tcp.direct`, `process.raw_udp.direct`, `process.unix_socket.direct` (direct sockets opened by uncontained subprocesses require OS/container isolation).
- **3 `UNSUPPORTED` paths:** `http2.cleartext`, `http3.quic`, `dns.encrypted_transport` (DoH/DoT).

---

## 5. Independent Completion Review Checklist

- **Bypass via supported outbound paths:** Every tracked Go outbound path in `internal/egress` routes through pinned dialers, redirect guards, and policy/evidence checks; `TestRepositoryHasNoUntrackedOutboundCallSites` passes with `0` untracked files. Direct process-level sockets remain explicitly `UNPROTECTED`.
- **Unauthorized redirect escape:** `proxy.fetch.http` scans, authorizes, and evidences every hop before dialing the next; `proxy.forward.http` and `proxy.connect.mitm` pre-validate `Location` targets before returning 3xx responses; `cli.admin_client.http` refuses redirects.
- **DNS rebinding after authorization:** `PinnedDialer` + `DialScanSnapshot` validate resolved IPs and re-verify in `Control` before `connect(2)`.
- **Session isolation / pooling:** `handleFetch` closes idle connections per request and attaches request/session context per hop; MCP HTTP and WebSocket sessions isolate baselines, rolling windows, and `ConnRegistry` handles.
- **BLOCK after buffered traffic / inspection failure:** `RunHTTPBridge` runs `inspectBridgeSSECrossEvent` before forwarding events and fails closed on `EvidenceFailure`; `handleFetch` and `forwardHTTPRequest` fail closed on redirect evidence/policy errors.
