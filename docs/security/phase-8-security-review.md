# Phase 8 — Independent Security Review

Date: 2026-12-17

## Review scope and honesty statement

Required scope: challenge every Phase 8 security guarantee, try to break DNS validation, IP classification, connection pinning, and redirect enforcement, then fix confirmed issues.

This review was performed as a structured adversarial self-review by the implementing engineer using the repository, new deterministic test suite, fuzzing, and manual code review. A separate external human reviewer or independent security team was not available in this environment. This document therefore records an internal adversarial review, not an external audit. Any statement below about "review" means this internal process.

Reviewed code:
- `internal/network/classify.go`, `resolve.go`, `dial.go`
- `internal/destination/floor.go` (classification delegation)
- `internal/scanner/core.go`, `dnsresolver.go`, `url.go` (SSRF DNS stages)
- `internal/proxy/dialer.go`, `proxy.go`, `forward.go`, `websocket.go`
- `internal/evidence/remote/guard.go`
- `internal/telemetry/exporters.go`
- `internal/mcp/transport/httpclient.go`, `wsclient.go`, `internal/mcp/proxy_http.go`
- Supporting tests in `internal/network`, `internal/network/security`, `internal/proxy`

## 1. Adversarial attempts and outcomes

| # | Attack attempted | Result |
|---|---|---|
| 1 | Hostname resolves to allowed fixture IP at scan time, then metadata address at dial time (Fetch). | Blocked/pinned: test observed exactly one resolver call for the scan; dial used the pinned IP. Without a snapshot, the rebind is blocked as `ssrf_metadata`. (`TestProxyFetchPinsValidatedIPAndIgnoresDNSRebind`) |
| 2 | Same rebind inside a redirect chain (hop 1 allowed, hop 2 changes answer after scan). | Initially failed during development: redirect hop did not use its own scan-time snapshot and re-resolved DNS. Fixed with `DialSnapshotHolder`; test then passed with one resolver call per hop. |
| 3 | Mixed DNS answer set: public IP plus `127.0.0.1`. | Rejected fail-closed at scanner/resolver; local fixture listener was never contacted. (`TestProxyFetchBlocksMixedDNSAnswers`, `TestResolveValidatesEveryAnswerAndMixedAnswersFailClosed`) |
| 4 | Alternate IPv4 encodings: integer, hex, octal, 2-part shorthand, IPv4-mapped IPv6, IPv4-compatible IPv6, NAT64, 6to4, Teredo. | Canonicalized/classified and blocked; local listener hit count stayed 0. (`TestProxyFetchDirectAndEncodedSSRFNeverReachLocalService`, `TestAlternateIPAndEmbeddedIPv6Floor`, classification tables) |
| 5 | IPv6 zone identifier (`fe80::1%eth0`) in resolver answers, literals, and policy. | Rejected as malformed in resolver answers; classified as non-overridable zone at policy/literal layer. (`TestZoneIdentifierAndMalformedAddresses`, `TestIPv6ClassificationAndEmbeddedIPv4`) |
| 6 | Redirect to loopback, metadata, IPv6 link-local, IPv4-mapped loopback, userinfo URL, redirect loop. | All non-200; private secret server received zero hits; loop bounded by 10-hop limit. (`TestProxyFetchRedirectToPrivateAndMetadataBlocked`) |
| 7 | Credential forwarding across redirect origins. | Cross-origin redirect stripped `Authorization`, `Proxy-Authorization`, `Cookie`; deterministic unit test and fuzz invariant pass. (`TestValidateRedirectDestination`, `FuzzRedirectDestinationValidation`) |
| 8 | DNS timeout / cancellation / NXDOMAIN / empty / malformed / oversized answer sets. | All fail closed with structured error kinds; timeout enforced promptly. (`TestResolveTimeoutCancellationAndNXDOMAIN`, `TestResolveAnswerCountBoundAndMalformedHandling`) |
| 9 | Stale cache poisoning: change DNS answer after cached resolution, advance clock past TTL. | Cache hit only before expiry; expired entry removed and reconsidered (blocked when answer changed to private). Cache bounded by `MaxCacheEntries`. (`TestResolverCacheRespectsTTLAndBounds`) |
| 10 | Dial retry bypass: first validated candidate fails, second must be used only if also validated. | Retry succeeded only across validated candidates; a blocked candidate aborts without retry. (`TestPinnedDialerRetriesOnlyValidatedCandidates`) |
| 11 | TLS/SNI confusion: connect to pinned IP but verify different hostname. | HTTP transport kept original hostname for SNI/certificate verification; server observed SNI `secure.fixture`; certificate verified. (`TestPinnedDialerPreservesTLSHostnameAndSNI`) |
| 12 | Resolver fallback without snapshot ignores cancellation or returns many records. | Code review found `context.Background()` and unbounded answers; replaced with `Scanner.LookupHost(ctx)` bounded by configured timeout/answer limit. Verified by tests and code inspection. |
| 13 | Evidence endpoint returns mixed public + metadata answers. | Pre-Phase-8 code skipped prohibited candidates and dialed allowed ones; replaced with `SecureResolver` all-answer validation (fail closed). Covered by resolver tests and evidence endpoint guard tests. |
| 14 | Telemetry syslog configured to metadata address. | Pre-Phase-8 raw dialer allowed it; now pinned dialer rejects metadata/link-local/multicast/unspecified/zone while allowing operator-configured private SIEM. Verified local UDP syslog exporter test still passes. |
| 15 | MCP transport constructed without a custom dialer. | Pre-Phase-8 fell back to `http.DefaultTransport`/gobwas default; now uses `DefaultSafeDialContext` (pinned, floor blocking, private allowed for operator-configured MCP servers). Existing MCP/transport tests pass. |
| 16 | Concurrent resolutions and policy changes under race detector. | 64-way resolver concurrency and 100-way mixed policy test pass; full repository `go test -race -count=1 ./...` passed with no data races. |
| 17 | Fuzz invariants: non-overridable ⇔ blocked by default; zone ⇒ non-overridable; resolver never returns an address its own policy rejects; redirect only http/https without userinfo; cross-origin credentials removed. | Five new fuzz targets plus two affected existing targets completed with no crashes, panics, or invariant failures. See `phase-8-test-report.md` for exec counts and durations. |
| 18 | Legacy numeric host passed directly to `PinnedDialer.DialContext` (e.g., `0x7f000001`). | Rejected as `invalid_target`; `SafeDialContext` canonicalizes via `destination.ParseIPLiteral` and validates literal. (`TestPinnedDialerBlocksPrivateMetadataAndEncodings`) |

## 2. Findings raised by this review and their disposition

| ID | Review finding | Severity | Disposition |
|---|---|---|---|
| R-1 | Redirect hop DNS pinning lost because Go's `http.Client` rebuilds redirect requests from the original context. | HIGH | Fixed with `DialSnapshotHolder` + `SafeDialContextWithHolder`; regression test added. |
| R-2 | Fallback dial path used `context.Background()` and unbounded OS resolver answers. | MEDIUM | Fixed with `Scanner.LookupHost(ctx)` and bounded controlled resolution; candidate membership checked in `Control`. |
| R-3 | Scanner truncated answers beyond `max_ips_per_host` and skipped malformed entries under fail-closed. | MEDIUM | Fixed: fail closed on oversize/malformed when `ssrf.fail_closed` is true. |
| R-4 | Evidence remote guard could dial a public answer from a mixed public/prohibited set and used an unbounded resolver. | MEDIUM | Fixed with `network.SecureResolver` and all-answer validation. |
| R-5 | Syslog exporter used an unvalidated raw dialer. | MEDIUM | Fixed with `PinnedDialer` (operator-private allowed; floor blocked). |
| R-6 | MCP transport default dialers were unvalidated when no dialer was passed. | MEDIUM | Fixed with `transport.DefaultSafeDialContext`. |
| R-7 | Special-purpose address registry coverage was incomplete in default internal CIDRs. | LOW | Fixed via `network.Classify` + `scanner.IsInternalIP` extension. |
| R-8 | Redirect targets did not explicitly reject userinfo/schemes or deterministically strip credentials. | LOW | Fixed in `validateRedirectDestination`. |
| R-9 | `PinnedDialer` accepted OS-interpretable legacy numeric hostnames as hostnames. | LOW | Fixed: `isLegacyNumericHost` rejects them. |

All confirmed high and medium findings in scope were fixed. No critical finding was found.

## 3. Rejected or accepted concerns (not bugs)

- **Trusted domains allow private answers:** Existing design permits `trusted_domains` (and `ssrf.ip_allowlist` / `allow_private_ips`) to permit internal destinations except the immutable floor. A mixed public+private answer for a trusted domain can therefore be allowed by design; metadata/link-local/multicast/unspecified/broadcast/zone remain blocked. This is documented operator policy, not an unmitigated bypass.
- **Loopback allowed via `ip_allowlist`:** Required for local fixtures/enterprise setups; allowlist cannot include non-overridable ranges (`config.validateSSRFAllowlist`). `ValidateDialTarget` still rejects metadata/link-local regardless.
- **Application-level mediation only:** Proxy code cannot stop an MCP subprocess or arbitrary local process from opening sockets. This is documented as a known limitation; host/container egress controls are required for host-level claims.
- **Caching:** Runtime scanner does not cache DNS, so stale-cache attacks do not apply there. Optional `SecureResolver` cache never serves expired entries and is bounded.
- **IPv6 NAT64 local-use `/48`:** Classified internal regardless of embedded IPv4; well-known `/96` embedded IPv4 is decoded and checked. Other non-standard layouts are not decoded and fall outside the documented guarantee.

## 4. Remaining risks

1. External independent review was not performed; a fresh reviewer should re-run the adversarial suite and inspect `internal/network` before an external security claim is made.
2. OS resolver compromise is out of scope; Watchman validates all returned addresses, but cannot attest to resolver integrity.
3. Trusted-domain wildcard and `allow_private_ips` configuration remains a powerful operator control; deployments should review these under `docs/configuration.md`.
4. Long-lived MCP HTTP handler dialers retain construction-time configuration; restart handlers after policy reload if an upstream destination snapshot changes.
5. Fuzzing was run as a 10-second smoke per target. This is evidence of no immediate crashes/invariant violations, not exhaustive proof of absence of bugs.
6. QUIC/HTTP3, raw UDP, and direct subprocess networking are not mediated by Watchman application proxy code.
7. Syslog and evidence endpoints are operator-configured trusted control-plane destinations; private-network allowance is intentional and should be restricted by network policy.

## 5. Review conclusion

Within the scope of the mediated application boundary, the Phase 8 implementation is substantially stronger than the pre-Phase-8 baseline: it has an auditable address classifier, fail-closed controlled resolution, pinned dialing verified against the socket peer, redirect-hop pinning fixed and tested, hardened MCP/evidence/telemetry dial paths, deterministic local-DNS red-team tests, race-free execution, and fuzz coverage on classification, resolution, policy, and redirect validation. The identified high and medium findings were fixed. Residual risks above must remain visible in any external claim or production deployment. Phase 8 should not be represented as externally audited or host-level egress isolation.
