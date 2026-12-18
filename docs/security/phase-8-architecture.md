# Phase 8 — DNS and Network Security Architecture

Date: 2026-12-17

## 1. Overview

Phase 8 adds a single, reusable network security layer (`internal/network`) and integrates it with WatchmanAI's existing scanner, proxy, MCP transport, evidence delivery, and telemetry paths. Existing enforcement, decision, audit, and receipt schemas are preserved.

```
Agent request
   │
   ▼
Proxy / MCP HTTP / WS / Fetch handler
   │  (existing ingress enforcement + URL/body/response inspection)
   ▼
Scanner URL pipeline (stage 7 literal floor, stage 14 DNS SSRF)
   │  uses scanner.Resolver (system or injected / host overrides)
   │  classifies via destination + network
   ▼
DialScanSnapshot {host, port, validated IP set}
   │
   ▼
SafeDialContext / DialSnapshotHolder / PinnedDialer
   │  validates candidates via scanner.ValidateDialTarget + network.AddressPolicy
   │  dials literal validated IP:port with net.Dialer
   │  Control(peer IP) re-checks exact candidate and policy
   ▼
Socket (TLS SNI / HTTP Host still original hostname)
```

## 2. Package `internal/network`

### 2.1 Address classification (`classify.go`)

- Uses `net/netip` for canonical representation.
- `Classify(netip.Addr) Classification` returns `Class`, `Internal`, `NonOverridable`, `MappedIPv4`, `Zone`, embedded IPv4 addresses, and a human-readable description.
- Normalization:
  - IPv6 zone identifiers → `ClassZone`, `Internal=true`, `NonOverridable=true`.
  - IPv4-mapped IPv6 → unmapped and classified as IPv4 (`MappedIPv4=true`).
  - IPv4 embedded in `64:ff9b::/96` (NAT64 well-known), `2002::/16` (6to4), `2001::/32` (Teredo server and XOR-obfuscated client), and `::/96` (IPv4-compatible) is classified; prohibited embedded addresses make the outer address non-overridable/internal.
- Registry coverage follows IANA IPv4 and IPv6 special-purpose registries, including RFC1918, loopback, link-local, CGNAT (100.64/10), multicast, unspecified, limited broadcast, IETF protocol assignments, documentation (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32, 3fff::/20), benchmarking (198.18/15, 2001:2::/48), reserved (240/4, 192.0.0/24, 192.31.196/24, 192.52.193/24, 192.88.99/24, 192.175.48/24, 2001:10::/28, 2620:4f:8000::/48, 5f00::/16, fec0::/10), discard (100::/64), NAT64 local-use (64:ff9b:1::/48), ORCHIDv2/AMT/AS112, unique local (fc00::/7), cloud metadata (169.254.169.254, 168.63.129.16, 100.100.100.200, fd00:ec2::254), and global unicast.
- Non-overridable floor: cloud metadata, link-local, multicast (including interface-local), unspecified, limited broadcast, and zone identifiers. Loopback/private/CGNAT/etc. are internal (blocked by default) but may be permitted by operator allowlist/trusted domain/`allow_private_ips`, preserving existing compatibility.
- `AddressPolicy`: `AllowPrivate` (operator override), `Deny` (explicit deny callback), `Allow` (explicit allow callback). `Check` always rejects non-overridable addresses before consulting AllowPrivate/Allow/Deny; public addresses pass. `DefaultAddressPolicy()` blocks all internal/non-overridable addresses.

### 2.2 Controlled resolver (`resolve.go`)

`SecureResolver` wraps any `HostResolver` (`LookupHost(ctx, host) ([]string, error)`, satisfied by `*net.Resolver` and scanner stubs) and optionally `TTLResolver` (reports a TTL).

Pipeline:
1. Handle IP literals directly (policy-checked).
2. Validate hostname (`ValidateHostname`): trim, single trailing dot, lowercase, length ≤ 253, reject zone `%`, path/URL delimiters, empty labels, control characters.
3. Optional cache lookup: entry is served only if `now < expiresAt`; expired entries are removed immediately and never served.
4. Resolve with `context.WithTimeout` (`Timeout`, default 5s).
5. Map failures to `ErrorKind` (`timeout`, `cancelled`, `nxdomain`, `lookup_error`, `empty_answer`, `malformed_answer`, `too_many_answers`, `address_blocked`) with non-sensitive diagnostic text.
6. Reject empty answers and answers exceeding `MaxAddrs` (default 16).
7. Parse every answer strictly (`ParseAddr`); reject malformed answers and zone identifiers in answer records; deduplicate preserving order; unmap IPv4-mapped.
8. Validate every answer with `AddressPolicy`; any prohibited answer fails the whole resolution (no partial acceptance).
9. If caching is enabled (`MaxCacheEntries > 0` and a positive TTL from `TTLResolver` or configured `CacheTTL`), store validated addresses with `expiresAt = now + min(TTL, MaxCacheTTL)` in a bounded LRU map. Cache is disabled by default in `NewResolver` callers that do not set it (runtime scanner does not use this cache).

Diagnostics: `Resolution` contains host, validated addresses, cached flag, TTL/expiry, duration, source, and raw answer count. Errors expose host, error kind, address class, and reason; resolver internal addresses/ports are not included.

### 2.3 Pinned dialer (`dial.go`)

`PinnedDialer.DialContext(ctx, network, addr)`:
- Validates host/port; rejects port 0 and invalid targets.
- Literal IP: parse via `ParseAddr`, unmap, policy check, dial literal.
- Hostname: reject legacy numeric spellings (`0x7f000001`, `2130706433`, `0177.0.0.1`, `127.1`, etc.), resolve through `SecureResolver`, use only validated addresses.
- Dial each validated candidate as a literal `ip:port` using `net.Dialer` with the configured timeout/keepalive.
- `Control` hook parses `controlAddr`, requires it to equal the expected candidate, and re-checks policy immediately before `connect(2)`.
- Security block errors returned from `Control` are not retried; ordinary connect failures may move to the next validated candidate.
- Returns typed `DialError` with reasons: `dns_rebind`, `ssrf_metadata`, `ssrf_private`, `dns_timeout`, `dns_cancelled`, `dns_error`, `invalid_target`, `connect_failed`.
- Original hostname is not passed to the OS resolver at dial time. Callers keep the hostname in the URL/Host and TLS `ServerName` for certificate verification and SNI.

## 3. Integration with existing systems

### 3.1 Scanner and destination floor
- `destination.IsNonOverridableSSRFTarget` now also returns true when `network.IsNonOverridableIP` is true (adds limited broadcast and zone handling).
- `scanner.IsInternalIP` returns true when `network.IsInternalIP` is true, in addition to configured internal CIDRs. This strengthens default internal-IP blocking without changing policy override paths.
- `scanner.checkSSRF` now fails closed on oversized answer lists and malformed answers when `ssrf.fail_closed` is true (default); non-fail-closed mode retains bounded truncation.
- `Scanner.LookupHost(ctx, host)` exposes the controlled resolver with the scanner's DNS timeout and answer-count bound for dial-time fallback.

### 3.2 Proxy dialer and redirects
- `SafeDialContext` remains the proxy's pinning dialer. It now accepts optional `DialSnapshotHolder` via `SafeDialContextWithHolder`.
- `DialSnapshotHolder` is a mutex-protected, defensively copied snapshot pointer. `handleFetch` creates one per outbound request; `CheckRedirect` updates it after re-scanning each hop (or clears it when a hop has no resolved IPs). This fixes snapshot propagation across Go's redirect reconstruction.
- Fallback resolution in `resolvePinnedDialAddresses` uses `Scanner.LookupHost(ctx, host)` (request context, timeout, answer cap) instead of `net.DefaultResolver.LookupIPAddr(context.Background(), ...)`. All answers are validated before any dial; snapshot candidates are sorted deterministically and the `Control` hook also verifies candidate membership.
- `validateRedirectDestination` enforces http/https scheme, rejects userinfo, and strips `Authorization`, `Proxy-Authorization`, and `Cookie` across origins.
- Existing transports: Fetch (redirects followed and re-scanned), Forward (redirects returned, not followed), CONNECT (opaque tunnel with SNI check), TLS MITM (inner requests re-scanned), WebSocket (dial pinned), SSE streaming (base transport).

### 3.3 MCP transports
- `transport.DefaultSafeDialContext` wraps `network.PinnedDialer` with `AddressPolicy{AllowPrivate: true}` (operator-configured local/private MCP servers allowed; metadata/link-local/multicast/unspecified/zone blocked).
- `NewHTTPClientWithDialer`, `DialWS`, and `HTTPHandler` use `DefaultSafeDialContext` when no dialer is supplied. Production CLI paths continue to pass `pinnedDialContext` using the scan-time snapshot (`internal/cli/runtime/run.go`, `internal/cli/runtime/mcp.go`).

### 3.4 Evidence remote guard
- `remote.Endpoint` owns a `network.SecureResolver` configured with the endpoint timeout, 16-answer bound, and `AddressPolicy{AllowPrivate: AllowPrivateNetworks}`.
- `dialContext` resolves once through `SecureResolver`, validates all answers, and dials validated literal IPs. `checkAddress` delegates to `AddressPolicy`.
- Existing endpoint validation (HTTPS requirement, no userinfo, no fragment, redirect same-origin/method preservation, 2-redirect limit, TLS verification enforced) is unchanged.

### 3.5 Telemetry
- Webhook/Splunk/Elastic exporters use `remote.Endpoint` (guarded client).
- Syslog exporter dials through `PinnedDialer` with `AddressPolicy{AllowPrivate: true}` (operator SIEM may be private; floor blocked), preserving TLS ServerName from the configured host. TLS handshake uses the exported timeout.

### 3.6 Policy and configuration
- No new policy engine was introduced; existing config fields and precedence remain:
  1. Immutable floor (literal and DNS floor) always evaluated first.
  2. Non-overridable floor blocks regardless of `trusted_domains`, `ssrf.ip_allowlist`, `allow_private_ips`.
  3. `allow_private_ips` or `trusted_domains` allow non-floor internal addresses (existing behavior).
  4. `ssrf.ip_allowlist` permits configured internal addresses unless floor.
  5. `internal` CIDRs plus default CIDRs plus `network.IsInternal` are blocked otherwise.
  6. `dns.host_overrides` resolves configured hostnames to validated literal IPs; override validation remains unchanged.
- Config validation (`ssrf.ip_allowlist` catch-all/host-bits/floor-overlap checks, DNS override validation) is unchanged; new classification supplements default blocking.
- Evidence integration: dial-time blocks continue to emit structured decisions (`connect_dial_blocked`, `http_dial_blocked`, `fetch_dial_blocked`, `ws_dial_blocked`) with `blockreason.SSRFMetadata` / `SSRFPrivateIP` / `SSRFDNSRebind`; no receipt schema change was made. New diagnostics avoid embedding resolver internals or credentials.

## 4. Configuration reference (existing fields used)

```yaml
ssrf:
  allow_private_ips: false
  block_metadata: true
  fail_closed: true
  dns_timeout_seconds: 5
  ip_allowlist: []          # cannot overlap non-overridable floor
dns:
  timeout_seconds: 5
  max_ips_per_host: 16      # answers above this fail closed when fail_closed=true
  host_overrides: {}        # hostname -> literal IP list
internal: [...]             # additional operator internal CIDRs
trusted_domains: [...]      # exempt from internal-IP checks, never from floor
```

No new required configuration keys were introduced; existing configs remain compatible.

## 5. Phase 8.2 — Network egress registry and coverage checker

Package `internal/egress` makes the network path boundary auditable:

- **`registry.go`**: explicit `Path` descriptors with stable IDs, transport, protocol, direction, scope, classification (`FULLY_ENFORCED`, `PARTIALLY_ENFORCED`, `OBSERVED_ONLY`, `UNPROTECTED`, `UNSUPPORTED`, `NOT_APPLICABLE`), enforcement components, source code paths, control matrix, capabilities, and gap notes. `Builtin()` registers 27 discovered paths. `Register` rejects duplicate IDs, invalid metadata, required controls marked `not_applicable`, hidden missing controls, and protected claims on unprotected/unsupported paths. Entries and canonical JSON are deterministic.
- **`check.go`**: `Analyze` derives missing controls from the control matrix and scope/capabilities, emits deterministic findings with categories (missing enforcement, prompt-injection bypass, secret DLP bypass, decision not enforced, incomplete evidence, untracked outbound connection, missing session isolation/cleanup, redirect safety, TLS verification, stream boundary), and flags inconsistent enforcement across equivalent transports (`http_egress`, `sse`, `websocket`, `mcp_http`).
- **`callsites.go`**: AST-based outbound call-site audit over non-test Go source. Any file containing `http.Client`/`http.Transport`/`http.NewRequest*`/HTTP `.Do`, `net.Dialer`/`net.Dial*`/`net.DefaultResolver`, `Lookup*`, `tls.Client`/`tls.Dial*`, or WebSocket dialers must be referenced by at least one registered path's `CodePaths`; otherwise it produces an `untracked_outbound_connection` finding.
- **Integration tests**: local HTTP/HTTPS/SSE fixtures exercise enforcement, evidence, session isolation, and connection-registry cleanup for representative paths; workspace tests verify every built-in code path exists and the repository has zero untracked outbound call-site files.
- **Reports**: see `phase-8.2-network-path-classification.md` for the 27-path inventory and 71 control-level findings, and `phase-8.2-completion-report.md` for validation and the final security review.

Registry boundaries: `FULLY_ENFORCED` means all required controls for the path's scope/capabilities are declared applied; it is not host-level containment or runtime config attestation. Following Phase 8.3 enforcement hardening, 18 of 27 paths are `FULLY_ENFORCED`, 3 remain `PARTIALLY_ENFORCED` (`cli.admin_client.http`, `proxy.connect.opaque`, `dns.resolution`), 3 are `UNPROTECTED` (`process.*`), and 3 are `UNSUPPORTED` (`http2.cleartext`, `http3.quic`, `dns.encrypted_transport`), with 0 cross-transport consistency gaps.

## 6. Phase 8.3 — Egress enforcement & bypass closure

Phase 8.3 closed the high-value application-level enforcement and consistency gaps identified in Phase 8.2:

- **Fetch redirect evidence & final-host attribution (`proxy.fetch.http`):** Every redirect hop in `CheckRedirect` is validated for scheme, userinfo, and HTTPS-to-HTTP downgrade (`validateRedirectURL`), scanned through `Proxy.Scanner` + `applyAdapter`, and emitted as `fetch_redirect` decision evidence (failing closed on durable evidence persistence error). Final response inspection and evidence record the actual final URL rather than only the initial target URL, and `handleFetch` closes idle connections on its per-request transport.
- **Forward & MITM redirect pre-validation (`proxy.forward.http`, `proxy.connect.mitm`):** Before returning an unfollowed 3xx redirect response downstream, Watchman resolves relative `Location` targets against the request URL, enforces scheme/userinfo/HTTPS-to-HTTP downgrade rules, and scans the target URL with `Scanner.Scan` + `applyAdapter` (emitting `forward_redirect_target` evidence and failing closed if blocked or if evidence persistence fails).
- **MCP stdio-to-HTTP bridge SSE cross-event inspection (`mcp.http.bridge.sse`):** `RunHTTPBridge` now maintains a bounded `httpstream.RollingWindow` across adjacent SSE events and runs `inspectBridgeSSECrossEvent` (both `ScanResponseWithSuppress` and inbound `ScanTextForDLP`, with `strip` failing closed as `block` across chunk boundaries) before per-event inspection or forwarding, recording `mcp_bridge_sse_cross_event` evidence with `partial_forwarded` metadata.
- **CLI admin client hardening (`cli.admin_client.http`):** `resolveAdminClient` now dials through `network.NewPinnedDialer` with `AddressPolicy{AllowPrivate: true}` (rejecting cloud metadata, link-local, multicast, unspecified, and zone-scoped addresses), sets `Proxy: nil`, enforces TLS 1.2+, and disables redirects (`CheckRedirect` + explicit 3xx rejection in `doJSON`).
- **Resolved IPv4/IPv6 special-purpose parity (`dns.resolution` / `scanner`):** `Scanner.checkSSRF` applies `network.IsInternalIP` to every resolved A/AAAA answer unless explicitly IP-allowlisted, keeping literal-IP and DNS-resolved enforcement consistent across IPv4 and IPv6 special-purpose ranges.
- **Environment proxy isolation:** `Proxy.handleFetch` and `Proxy.forwardHTTPRequest` / `proxy.go` transports set `Proxy: nil` (when not explicitly overridden in tests) so `HTTP_PROXY`/`HTTPS_PROXY` environment variables cannot silently chain or bypass Watchman's pinned dialer.

## 7. Known limitations

- Application-level mediation only; direct subprocess or host-level egress is out of scope and requires OS/container controls. The egress registry records these paths as `UNPROTECTED`, not covered.
- POSIX has no atomic connect-by-name-and-expected-IP syscall; `Control` re-check plus literal-IP dialing is the strongest portable approach.
- System resolver does not expose DNS TTL, so runtime resolution is uncached; custom resolvers can supply TTL to `SecureResolver`.
- Public internet destinations remain allowed unless operator policies (allowlist, blocklist, request policy) restrict them.
- NAT64 local-use prefix embedded IPv4 decoding is limited to the well-known `/96` layout; the local-use `/48` is classified internal.
- Long-lived MCP HTTP handler transports hold the dialer configured at construction; hot reload of scanner/config does not replace an already-constructed handler's dialer.
