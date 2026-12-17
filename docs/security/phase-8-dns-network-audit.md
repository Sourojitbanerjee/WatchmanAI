# Phase 8 — DNS and Network Security Repository Audit

Date: 2026-12-17
Scope: WatchmanAI working tree at commit `47433f5` plus uncommitted Phase 8 changes.
Status: Audit complete; all confirmed findings below were addressed in the workspace except where explicitly marked residual.

## 1. Existing architecture (before Phase 8)

WatchmanAI had a multi-layer destination defense spread across four packages:

| Area | Files / functions |
|---|---|
| Canonical target and IP spelling | `internal/destination/normalize.go` (`New`, `ParseHostPort`, `NormalizeHost`, `NormalizeIP`), `internal/destination/ip.go` (`ParseIPLiteral`, inet_aton hex/octal/integer/shorthand parsing) |
| Embedded IPv4 and immutable SSRF floor | `internal/destination/embedded.go` (`EmbeddedIPv4`, `SSRFForms`, `ContainsAnySSRFForm`), `internal/destination/floor.go` (`IsCloudMetadataIP`, `IsNonOverridableSSRFTarget`) |
| Domain matching and IDNA | `internal/destination/domain.go` (`MatchDomain`, `MatchesDomainList`, IDNA lookup profile) |
| DNS abstraction and snapshot | `internal/scanner/dnsresolver.go` (`Resolver`, `StaticOverrideResolver`, `DialScanSnapshot`, `ValidateDialTarget`) |
| URL scan pipeline and DNS SSRF | `internal/scanner/url.go` (`runURLPipeline`, stage 14 `checkSSRF`, `classifyDNSError`), `internal/scanner/core.go` (`IsInternalIP`, `IsIPAllowlisted`, `IsTrustedDomain`, `coreFloorCIDRs`) |
| Dial-time pinning | `internal/proxy/dialer.go` (`SafeDialContext`, `resolvePinnedDialAddresses`, `DialBlockError`) |
| Fetch / forward / CONNECT / MITM / WS / SSE | `internal/proxy/proxy.go` (`handleFetch`), `internal/proxy/forward.go` (`handleConnect`, `handleForwardHTTP`, `forwardHTTPRequest`, `interceptTLSTunnel`), `internal/proxy/websocket.go` (`handleWebSocket`), `internal/proxy/sse_stream.go` |
| MCP transports | `internal/mcp/transport/httpclient.go`, `internal/mcp/transport/wsclient.go`, `internal/mcp/proxy_http.go` (`HTTPHandler`, `RunHTTPBridge`), `internal/mcp/proxy_ws.go`, CLI wiring in `internal/cli/runtime/run.go` and `internal/cli/runtime/mcp.go` (`pinnedDialContext`) |
| Evidence remote delivery | `internal/evidence/remote/guard.go` (`NewEndpoint`, `dialContext`, `checkAddress`), `internal/evidence/remote/fetch.go` |
| Telemetry exporters | `internal/telemetry/exporters.go` (`httpExporter` via `remote.Endpoint`, `syslogExporter`) |
| Config and validation | `internal/config/schema.go` (`SSRF`, `DNS`), `internal/config/defaults.go` (`defaultInternalCIDRs`), `internal/config/validate.go` (`validateSSRFAllowlist`, `validateDNSOverrides`, `nonOverridableSSRFRanges`) |
| Existing tests | `internal/scanner/scanner_test.go` (SSRF/rebind/URL stages), `internal/proxy/proxy_test.go` (`TestDNSRebindingSafeDialerPinsSnapshotIP`), `internal/destination/destination_test.go`, `internal/config/phase2_config_test.go`, `internal/evidence/remote/remote_test.go`, `internal/evidence/remote/fetch_test.go` |

### Request-to-socket execution path (Fetch / Forward / WS)

1. HTTP request reaches `Proxy.ServeHTTP` (`internal/proxy/proxy.go`).
2. Transport is classified (fetch, forward, CONNECT, WebSocket) and ingress is authorized by the Phase 4 engine.
3. `Scanner.Scan` / `ScanWebSocket` / `ScanConnect` runs the 16-stage URL pipeline. Stage 7 checks literal-IP floors; stage 14 resolves DNS through the configured `scanner.Resolver`, evaluates the floor before `trusted_domains` and `allow_private_ips`, then internal CIDRs and `ssrf.ip_allowlist`, and returns `SSRFResolvedIPs`.
4. `SnapshotFromResult` builds a `DialScanSnapshot` (host, port, IP set) from the scan result.
5. Outbound code installs `SafeDialContext(scanner, timeout, snapshot)` as the transport `DialContext`. `resolvePinnedDialAddresses` turns the snapshot IP set into literal `ip:port` candidates, or resolves and validates once when no snapshot contains the host. A `net.Dialer.Control` hook re-parses the socket peer IP and runs `Scanner.ValidateDialTarget`.
6. TLS hostname verification and HTTP `Host` are supplied by the caller (`tls.Config.ServerName`, request URL host), not by the dial address.

### All outbound network paths found

| Path | Resolver/dialer before Phase 8 | Destination policy before Phase 8 |
|---|---|---|
| Fetch `/fetch` (redirects followed in-process) | `SafeDialContext` | URL pipeline per hop; `CheckRedirect` re-scans |
| Forward HTTP proxy | `SafeDialContext` | URL pipeline; redirects returned to client, not followed |
| CONNECT tunnel (opaque) | `SafeDialContext` | CONNECT scan + snapshot; SNI verification |
| CONNECT + TLS MITM inner requests | `SafeDialContext` | Inner URL + body inspection; re-scan |
| WebSocket proxy | `SafeDialContext` | WebSocket scan + snapshot; frame inspection |
| SSE streaming | Same transport as Fetch/Forward | Same as base transport |
| MCP HTTP client / HTTP handler / bridge | Caller-supplied dialer (CLI passes `pinnedDialContext`); constructors defaulted to `http.DefaultTransport` | Upstream scan performed by CLI; library constructors had no default policy |
| MCP WebSocket client | Caller-supplied dialer; `nil` used gobwas default dialer | Same |
| MCP stdio subprocess | OS subprocess networking is not mediated | Sandbox isolation when enabled; no network mediation |
| Remote evidence delivery | `Endpoint.dialContext` using `net.DefaultResolver.LookupIPAddr` | `checkAddress`: floor + loopback + `IsPrivate` unless `AllowPrivateNetworks` |
| Telemetry webhook/Splunk/Elastic | `remote.Endpoint.Client()` | Same guard as remote evidence |
| Telemetry syslog (UDP/TCP/TLS) | Raw `net.Dialer` / `tls.DialWithDialer` | None (operator-configured) |
| Kill switch / admin listener, proxy listeners | Inbound only | Not outbound |
| CLI diagnostics | No outbound dialing; offline explain uses placeholder resolver | n/a |

## 2. Existing protections

- Literal IP parsing covers canonical, hex, integer, octal, and 2/3-part inet_aton forms, and strips IPv6 zones (`destination.ParseIPLiteral`).
- Embedded IPv4 extraction covers NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32`, and IPv4-compatible `::/96`.
- Non-overridable floor blocks cloud metadata, link-local, multicast, interface-local multicast, and unspecified addresses; `ssrf.ip_allowlist` cannot overlap floor ranges (`config.validateSSRFAllowlist`).
- Snapshot binds host, port, and IP set; `ValidateDialTarget` rejects address or port mismatches as DNS rebind.
- DNS resolution is bounded by `ssrf.dns_timeout_seconds` / `dns.timeout_seconds` and fails closed on resolver errors when `ssrf.fail_closed` is true (default true).
- DNS overrides are validated as hostnames mapping to literal IPs only.

## 3. Trust boundaries

| Boundary | Untrusted side | Trusted side | Notes |
|---|---|---|---|
| Agent → Watchman proxy | Agent requests, URLs, headers, bodies | Watchman policy engine | All mediated transports cross here |
| Watchman → DNS resolver | Untrusted answer records | Scanner/dial policy | System or configured resolver is not trusted to return safe addresses |
| Watchman → socket | Validated address set | Kernel TCP/UDP stack | POSIX `connect(2)` has no connect-by-hostname-with-pinned-IP; Watchman connects to literal IP and re-checks in `Control` |
| Operator config → Watchman | Not untrusted in the agent model | Internal CIDRs, allowlist, host overrides, telemetry endpoints | Operator can misconfigure; validation rejects dangerous allowlist overlap |
| Watchman → MCP subprocess | Child process runs with local OS privileges | Host OS sandbox | Child can open sockets directly; host egress isolation is outside Watchman's proxy boundary |
| Watchman → syslog/evidence sinks | Operator-configured infrastructure | Sink | Control-plane, not agent-controlled |

## 4. Confirmed findings

Severity uses CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL. Each finding references pre-Phase-8 code.

### F-1 (HIGH) — Redirect hop snapshot was not reliably bound to the dialer
- Evidence: `internal/proxy/proxy.go` `handleFetch` `CheckRedirect` set the next hop snapshot with `*nextReq = *nextReq.WithContext(ContextWithDialSnapshot(...))`, while the transport dialer used the fixed initial `snapPtr`. Go's `http.Client` constructs redirect requests from the original request context, so a context mutation inside `CheckRedirect` is not guaranteed to reach the transport's `DialContext`. The redirected host therefore fell into the fallback branch of `resolvePinnedDialAddresses`, which re-resolved DNS at dial time instead of using the hop's scan-time snapshot.
- Impact: The redirect hop was still re-validated by the fallback (metadata/private answers remained blocked), so this was not an immediate private-network bypass. It did break the pinning guarantee for redirect hops and could connect to a different public address than the one scanned for the same host. This violates the invariant "the validated IP is the actual dial destination".
- Fix: Added `DialSnapshotHolder` (`internal/proxy/dialer.go`) and `SafeDialContextWithHolder`. `handleFetch` creates one holder per outbound fetch; `CheckRedirect` updates it after each hop scan, and the dialer reads the holder on every dial. A redirect test (`TestProxyFetchDNSChangeDuringRedirectChainStillPins`, `TestProxyFetchPinsValidatedIPAndIgnoresDNSRebind`) verifies the resolver is called once per hop and DNS changes after the scan cannot affect the connection.

### F-2 (MEDIUM) — Proxy fallback dial ignored request context and exceeded DNS answer bounds
- Evidence: `internal/proxy/dialer.go` `resolvePinnedDialAddresses` called `net.DefaultResolver.LookupIPAddr(context.Background(), host)` when no matching snapshot existed. It ignored cancellation/deadline and accepted an unbounded answer list.
- Impact: A cancelled request could still perform a blocking lookup; an attacker-controlled resolver returning many records could cause unbounded work. Addresses were still validated before dialing.
- Fix: Added `Scanner.LookupHost(ctx, host)` (`internal/scanner/dnsresolver.go`) with the configured timeout and `dns.max_ips_per_host` bound, and used it in the fallback path with the request context. When no scanner exists, a 5-second context-bounded lookup is used. Snapshot candidates are sorted for deterministic ordering and re-checked against the validated candidate set in `Control`.

### F-3 (MEDIUM) — DNS answer truncation and malformed-answer skipping were fail-open for excess records
- Evidence: `internal/scanner/url.go` `checkSSRF` truncated `ips` to `s.dnsMaxIPs` when `len(ips) > s.dnsMaxIPs`, then `destination.ParseResolved` silently skipped unparseable entries as long as at least one valid IP remained.
- Impact: With more answers than the bound, prohibited answers beyond the cut were not evaluated. With mixed valid/malformed answers, malformed entries were silently dropped instead of failing closed.
- Fix: Under `ssrf.fail_closed` (default), oversized answer sets and any malformed answer now block the request with `ClassInfrastructureError`. Non-fail-closed mode retains the previous bounded truncation behavior.

### F-4 (MEDIUM) — Evidence and telemetry HTTP guard validated partially and resolved without bounds
- Evidence: `internal/evidence/remote/guard.go` `dialContext` used `net.DefaultResolver.LookupIPAddr` with no timeout or answer bound, then looped over candidates skipping prohibited ones and dialing the first allowed address. `checkAddress` only checked floor, loopback, and `net.IP.IsPrivate`.
- Impact: Mixed prohibited/public answers could dial the public address instead of failing closed; special-purpose ranges (CGNAT, documentation, benchmarking, reserved, embedded transition forms, broadcast) were not classified as prohibited; DNS resolution had no explicit timeout.
- Fix: `Endpoint` now owns a `network.SecureResolver` (context timeout, 16-answer bound, malformed rejection, full classification, fail-closed validation of every answer before dialing any). `dialContext` resolves once through it and dials only validated literal IPs. `checkAddress` delegates to `network.AddressPolicy` (private networks only when `AllowPrivateNetworks` is set; non-overridable floor always blocked).

### F-5 (MEDIUM) — Telemetry syslog exporter used an unvalidated raw dialer
- Evidence: `internal/telemetry/exporters.go` `syslogExporter.Export` used `net.Dialer` / `tls.DialWithDialer` directly on the configured address.
- Impact: Metadata and other non-overridable destinations were reachable from a misconfigured or compromised config path, and no pinning or resolver timeout applied.
- Fix: Syslog now dials through `network.PinnedDialer` with `AllowPrivate: true` (operator-configured SIEM may be on a private network) so non-overridable metadata/link-local/multicast/unspecified/zone destinations are blocked and the connection is pinned to a validated address. TLS now uses `tls.Client(...).HandshakeContext` on the pinned connection with the configured timeout.

### F-6 (MEDIUM) — MCP transport constructors defaulted to uncontrolled dialers
- Evidence: `internal/mcp/transport/httpclient.go` `NewHTTPClientWithDialer` only replaced `tr.DialContext` when a dialer was supplied; otherwise `http.DefaultTransport`'s dialer was used. `internal/mcp/transport/wsclient.go` `DialWS` passed a nil `NetDial` to gobwas when none was supplied. `internal/mcp/proxy_http.go` `NewHTTPHandler` had the same default when `HTTPOptions.DialContext` was nil.
- Impact: CLI paths supplied `pinnedDialContext`, but library users or future call sites could get an unvalidated default dialer. The operator-configured MCP upstream is a trusted-config destination, yet metadata/link-local could still be reached without validation.
- Fix: Added `transport.DefaultSafeDialContext` (pinned `network.PinnedDialer` with `AllowPrivate: true` so local MCP fixtures work; floor stays blocked). Used it in HTTP client, WebSocket client, and `HTTPHandler` when no dialer is provided. CLI still passes the stricter scan-snapshot `SafeDialContext`.

### F-7 (LOW) — Special-purpose address coverage was incomplete
- Evidence: `internal/config/defaults.go` `defaultInternalCIDRs` and `internal/scanner/core.go` `coreFloorCIDRs` covered RFC1918, loopback, link-local, multicast, unspecified, CGNAT, and metadata, but omitted IPv4 `192.0.0.0/24`, `192.31.196.0/24`, `192.52.193.0/24`, `192.88.99.0/24`, `192.175.48.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, and IPv6 `100::/64`, `2001:2::/48`, `2001:3::/32`, `2001:4:112::/48`, `2001:10::/28`, `2001:20::/28`, `2620:4f:8000::/48`, `3fff::/20`, `5f00::/16`, `fec0::/10`, `64:ff9b:1::/48`.
- Impact: Those ranges bypassed default internal-IP checks unless explicitly added to `internal`.
- Fix: Added `internal/network/classify.go` with an auditable IANA special-purpose registry. `destination.IsNonOverridableSSRFTarget` now also consults `network.IsNonOverridable` (adds broadcast and zone identifiers), and `scanner.IsInternalIP` also consults `network.IsInternal`. Non-overridable floor remains limited to metadata/link-local/multicast/unspecified/broadcast/zone so legitimate operator allowlists keep working.

### F-8 (LOW) — Redirect credentials, userinfo, scheme changes were not explicitly constrained
- Evidence: `internal/proxy/proxy.go` `handleFetch` `CheckRedirect` only checked redirect count and re-scanned the URL. Go's client strips `Authorization` across domains itself, but no explicit policy existed for userinfo in redirect targets, non-HTTP(S) schemes, or deterministic credential stripping across origins.
- Fix: Added `validateRedirectDestination` (`internal/proxy/dialer.go`), called from `CheckRedirect`: rejects non-http/https schemes and URLs with userinfo, removes `Authorization`, `Proxy-Authorization`, and `Cookie` when the redirect target has a different origin than the original request. Covered by `internal/proxy/fuzz_test.go` and the redirect integration tests.

### F-9 (INFORMATIONAL) — No runtime DNS cache, therefore no stale-cache exposure
- Evidence: `internal/scanner/core.go` resolves through `scanner.Resolver` per scan; no cache exists.
- Decision: Keep runtime resolution uncached to avoid stale answers without TTLs from the OS resolver. `network.SecureResolver` provides an optional, bounded, TTL-respecting cache (disabled by default, no stale serving) for callers that can supply TTLs or explicitly opt in.

### F-10 (INFORMATIONAL) — Residual architectural limitations
- POSIX offers no connect-by-hostname-with-expected-IP call; pinning relies on resolving once, dialing literal IPs, and re-checking the peer in a socket `Control` hook.
- Stdio MCP subprocesses and sandboxed processes can open sockets without Watchman mediation unless host/container egress isolation is used.
- Operators can configure `trusted_domains`, `allow_private_ips`, or explicit internal CIDRs that widen policy; the non-overridable floor and allowlist validation still apply.
- `net.DefaultResolver` does not expose DNS TTLs, so runtime resolution is deliberately not cached.

## 5. Implemented architecture (summary)

`internal/network` now provides:

1. `classify.go` — normalized `net/netip` classification with `Class`, `Internal`, `NonOverridable`, IPv4-mapped unmapping, IPv6 zone detection, embedded IPv4 evaluation for NAT64/6to4/Teredo/IPv4-compatible prefixes, and `AddressPolicy` (deny, allow-private, allow function; non-overridable checked first).
2. `resolve.go` — `SecureResolver`: hostname validation, context-bounded timeout, answer-count cap, malformed-answer rejection, validation of every answer, fail-closed mixed-answer handling, and optional bounded LRU cache keyed with per-entry expiry (`TTLResolver` or configured TTL capped by `MaxCacheTTL`); expired entries are removed and never served.
3. `dial.go` — `PinnedDialer`: resolves and validates through `SecureResolver`, dials validated literal IPs only, rejects legacy numeric host spellings, re-verifies the exact peer address in `Control` before `connect(2)`, retries only across validated candidates, never retries a security block.

Integration: `destination` floor → `network` classification; `scanner.IsInternalIP` → `network.IsInternal`; proxy `SafeDialContext`/holder → controlled lookup + redirect snapshots; evidence remote guard → `SecureResolver`/`AddressPolicy`; telemetry syslog and MCP transport defaults → `PinnedDialer`.

## 6. Implementation sequence

Stage 8.1 audit and threat model (this document and `phase-8-threat-model.md`) → 8.2 classification engine → 8.3 secure resolver → 8.4 pinning/rebinding protection → 8.5 SSRF/redirect enforcement → 8.6 centralized connection enforcement (proxy, MCP, evidence, telemetry) → 8.7 policy/evidence integration → 8.8 red-team tests (`internal/network/security`) → 8.9 fuzz/race/benchmark validation → 8.10 security review (`phase-8-security-review.md`). See `phase-8-test-report.md` for executed results.
