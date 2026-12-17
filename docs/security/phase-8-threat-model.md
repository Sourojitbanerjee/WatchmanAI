# Phase 8 — DNS and Network Security Threat Model

Date: 2026-12-17

## 1. Assets and security goals

| Asset | Goal |
|---|---|
| Local host services and loopback interfaces | Never reachable through agent-mediated outbound requests unless explicitly allowlisted by operator policy (and never via non-overridable floor ranges). |
| Cloud instance metadata and link-local services | Never reachable through any mediated path, including via redirects, alternate IP spellings, embedded IPv6 forms, or trusted-domain rules. |
| Internal/private networks | Blocked by default; reachable only through explicit operator configuration (`internal`, `trusted_domains`, `ssrf.ip_allowlist`, `ssrf.allow_private_ips`). |
| Agent credentials and sensitive headers | Not forwarded across redirect origins; not echoed into logs or diagnostics. |
| TLS identity | Certificate validation and SNI remain bound to the original hostname even when the socket is dialed to a pinned IP. |
| Evidence and decision integrity | Dial-time blocks are reported as structured decisions with appropriate `blockreason` codes and durable evidence when configured. |
| Watchman availability | Resolver and connection handling remain bounded under hostile DNS answers, timeouts, cancellations, and concurrency. |

## 2. Adversaries

- **A1: Malicious or compromised agent / LLM output** — controls URLs, tool calls, redirects, request bodies, and MCP traffic through Watchman.
- **A2: Attacker-controlled DNS / domain owner** — controls authoritative DNS answers for a hostname the agent is allowed to request; can return multiple records, change records over time, return malformed answers, or embed prohibited IPv4 inside IPv6 transition formats.
- **A3: Malicious upstream / redirector** — returns HTTP 3xx to prohibited destinations, loops, userinfo, scheme changes, or credential-harvesting hosts.
- **A4: Misconfigured or compromised configuration** — sets dangerous allowlists, host overrides, internal CIDRs, or telemetry destinations. Config validation and the immutable floor limit impact; operator misconfiguration remains partly trusted.
- **A5: Local unprivileged process** — attempts to reach local services; only relevant if the agent is coerced into making the request through Watchman.
- **A6: MCP server or subprocess** — may be malicious, but connections made directly by the subprocess without Watchman are outside the mediated boundary.

## 3. Threat scenarios and mitigations

| ID | Scenario | Mitigation | Verified by |
|---|---|---|---|
| T1 | DNS rebinding: hostname resolves to allowed IP during scan, then prohibited IP during dial. | Scan snapshot pins validated IPs; dialer connects only to literal pinned IPs; `Control` re-checks peer IP against validated candidates; snapshot mismatch is rejected as rebind. | `TestPinnedDialerConnectsOnlyToValidatedAddress`, `TestProxyFetchPinsValidatedIPAndIgnoresDNSRebind`, `TestProxyFetchDNSChangeDuringRedirectChainStillPins` |
| T2 | Rebinding across redirect chain. | Each redirect hop is re-scanned and its snapshot is written to `DialSnapshotHolder`; dialer reads the current hop snapshot. Stale snapshots cleared when a hop has no resolved IPs. | `TestProxyFetchDNSChangeDuringRedirectChainStillPins` |
| T3 | Mixed DNS answers (public + metadata/private). | `SecureResolver` validates all answers and rejects the entire resolution on any prohibited answer; scanner floor/internal checks scan every answer. | `TestResolveValidatesEveryAnswerAndMixedAnswersFailClosed`, `TestProxyFetchBlocksMixedDNSAnswers` |
| T4 | Alternate IPv4 spellings (hex/octal/integer/shorthand), IPv4-mapped IPv6, IPv6 zone identifiers, IPv4 embedded in NAT64/6to4/Teredo. | `destination.ParseIPLiteral` canonicalizes legacy spellings; `network.Classify` unmaps IPv4-mapped, flags zones as non-overridable, and evaluates embedded IPv4; scanner stages check both literal and resolved forms. | `TestAlternateIPAndEmbeddedIPv6Floor`, `TestIPv6ClassificationAndEmbeddedIPv4`, `TestProxyFetchDirectAndEncodedSSRFNeverReachLocalService` |
| T5 | Redirect to loopback, link-local, metadata, IPv6 mapped, userinfo URL, non-HTTP scheme, or loop. | Redirect destination validation rejects schemes/userinfo, re-runs the full URL scanner, enforces 10-hop limit, and pins each hop. | `TestProxyFetchRedirectToPrivateAndMetadataBlocked`, `FuzzRedirectDestinationValidation` |
| T6 | DNS resolver timeout, failure, NXDOMAIN, empty answer, malformed answer, excessive answers. | Fail-closed defaults in scanner and `SecureResolver`; bounded timeout, max 16 answers, malformed rejection; diagnostics use structured error kinds without internal resolver details. | `TestResolveTimeoutCancellationAndNXDOMAIN`, `TestResolveAnswerCountBoundAndMalformedHandling` |
| T7 | Slow/hostile resolver blocks the proxy. | Configurable timeout enforced with `context.WithTimeout`; dial fallback uses request context; cancellation maps to cancelled error. | `TestPinnedDialerTimeout`, `TestConcurrentResolveAndDialPolicy`, race test |
| T8 | DNS cache poisoning / stale answers. | Runtime scanner does not cache. Optional `SecureResolver` cache is bounded, LRU, TTL-bound, disabled by default, and expired entries are deleted and never served. | `TestResolverCacheRespectsTTLAndBounds` |
| T9 | Credential forwarding across redirect origins. | `validateRedirectDestination` strips `Authorization`, `Proxy-Authorization`, and `Cookie` on cross-origin redirects; fetch proxy does not forward client credentials by default. | `TestProxyFetchRedirectStripsCredentialsAcrossOrigins` |
| T10 | TLS hostname mismatch hidden by IP pinning (connecting to validated IP with wrong certificate or SNI). | Dialer connects to IP; HTTP transport uses original URL host for SNI and certificate verification; WebSocket sets `ServerName`; CONNECT SNI verification rejects domain fronting. | `TestPinnedDialerPreservesTLSHostnameAndSNI`, existing `TestConnectTunnelSNIAndTLSInterception` |
| T11 | Evidence/telemetry endpoint reaches metadata or internal service. | Remote evidence HTTP guard uses `SecureResolver` + `AddressPolicy`; syslog uses pinned dialer with floor blocked; redirects refused cross-origin. | `TestSSRFGuardBlocksMetadataAndLoopbackByDefault`, telemetry exporter tests |
| T12 | MCP transport falls back to default dialer. | `DefaultSafeDialContext` used when no caller dialer is supplied; CLI supplies scan-pinned dialer. | `internal/mcp` and `internal/telemetry` tests |
| T13 | Resource exhaustion via concurrency, answer count, redirect loops, large responses. | Bounded answer count, cache entries, redirect limit, concurrency caps (`wsSem`, `tunnelSem`, rate limits), max body/response bytes. | `TestConcurrentResolveAndDialPolicy`, existing proxy/scanner tests |

## 4. Security invariants

- **INV-1**: No mediated dial connects to an address whose classification is non-overridable, regardless of allowlists, trusted domains, or `allow_private_ips`.
- **INV-2**: The IP dialed for a hostname is one of the addresses returned and validated for that hostname in the same request/hop; no second resolution may replace it.
- **INV-3**: Every resolved address in an answer set is validated; any prohibited answer fails the whole host resolution.
- **INV-4**: Resolver timeout, cancellation, malformed answers, empty answers, and over-limit answers fail closed unless the operator explicitly disabled `ssrf.fail_closed`.
- **INV-5**: TLS SNI and certificate verification use the original hostname, never the pinned IP literal.
- **INV-6**: Redirect targets are re-authorized with the full URL pipeline and cannot bypass scheme, credential, or destination checks.
- **INV-7**: Surface-level diagnostics do not reveal resolver internals, credentials, or sensitive infrastructure details; host and destination class are sufficient for investigation.
- **INV-8**: Cached DNS results, when enabled, are never served past their TTL and the cache is bounded.

## 5. Fail-closed matrix

| Condition | Default behavior | Where |
|---|---|---|
| DNS timeout | Block (`ClassInfrastructureError`, DNS error kind timeout) | `scanner.checkSSRF`, `network.SecureResolver`, `PinnedDialer` |
| Resolver failure / NXDOMAIN | Block | same |
| Empty answer | Block | same |
| Malformed answer | Block | same |
| Answer count > `dns.max_ips_per_host` | Block | `scanner.checkSSRF`, `SecureResolver` |
| Mixed public + prohibited | Block entire host | `scanner.checkSSRF`, `SecureResolver` |
| Literal invalid/non-canonical numeric host | Block | `destination.ParseIPLiteral` fallback via resolver; `PinnedDialer` rejects legacy numeric hostnames |
| Policy check failure | Block | `network.AddressPolicy`, `ValidateDialTarget` |
| Connection failure | Error (no unvalidated retry; retries only across validated candidates) | `PinnedDialer`, `SafeDialContext` |
| Redirect validation failure | Abort redirect chain with error | `handleFetch` |
| Context cancellation | Block / cancelled error | scanner, resolver, dialer |
| `ssrf.fail_closed: false` | Operator override: DNS errors may allow (legacy compatibility); answer validation for literal/floor still applies | `internal/scanner/url.go` |

## 6. Trust boundaries and residual risks

1. **OS resolver trust**: Watchman consumes answers from the system resolver or injected resolver. A compromised local resolver can lie, but Watchman still validates every returned address against policy and pins the validated result.
2. **Process-level boundary**: MCP stdio subprocesses and local binaries can open sockets outside Watchman. Host/container egress controls are required for host-level guarantees; Watchman does not claim host egress protection.
3. **Operator configuration**: `trusted_domains` (including wildcards), `ssrf.ip_allowlist`, `allow_private_ips`, and `no_proxy`-style client behavior can widen policy. Config validation blocks allowlist overlap with floor ranges and warns on wildcard trusted domains.
4. **Public IPv4/IPv6**: Watchman blocks special-purpose and internal ranges; it does not block all public internet destinations unless the operator enables allowlisting/blocklists.
5. **QUIC/HTTP3**: Watchman's HTTP transports use TCP (and WebSocket TCP); raw UDP from agent subprocesses is not mediated. Syslog UDP is operator-configured control-plane traffic.
6. **DNS TTL**: System resolver APIs do not expose TTLs, so protocol-level TTL enforcement applies only to `TTLResolver` callers/custom resolvers; runtime scanner deliberately does not cache.
7. **Embedded IPv4 in non-standard IPv6 positions**: NAT64 local-use prefix (`64:ff9b:1::/48`) is classified internal, but only the well-known `/96` position is decoded for embedded IPv4. Other transition formats outside the listed prefixes fall back to global-unicast classification.
8. **Connection reuse after policy change**: Proxy transports are created per request for fetch/forward; MCP HTTP handler keeps a pinned transport per configured upstream. Hot-reload of config updates the proxy scanner/config; existing pinned connections in long-lived MCP handlers retain their original dialer snapshot until handler restart. This is documented in `docs/security/phase-8-security-review.md`.
