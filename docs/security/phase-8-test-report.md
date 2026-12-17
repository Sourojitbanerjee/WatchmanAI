# Phase 8 — DNS and Network Security Test Report

Date: 2026-12-17
Environment: macOS (darwin/arm64, Apple M2), Go toolchain `go1.26.12`, Staticcheck v0.8.2, Gitleaks (local binary), `golang.org/x/vuln/cmd/govulncheck` v1.11.0.

All tests are deterministic and local. Security-critical tests use injected resolvers, a loopback UDP DNS server, and loopback HTTP/TLS listeners. No test uses public DNS or real cloud infrastructure.

## 1. Validation command results

| Command | Result | Notes |
|---|---|---|
| `gofmt -s -l .` | Exit 0, no output | Formatting clean. |
| `go vet ./...` | Exit 0 | No findings. |
| `go test -count=1 ./...` | Exit 0 | All packages `ok` (including new `internal/network` and `internal/network/security`). |
| `go test -race -count=1 ./...` | Exit 0 | Full repository race run, all packages `ok`. No data races. |
| `staticcheck ./...` | Exit 0, no output | After fixing 2 test-only `U1000` findings from the first Phase 8 staticcheck run (unused test helper field/method). |
| `govulncheck ./...` | Exit 0 | "Your code is affected by 0 vulnerabilities." One module-required vulnerability is reported but not called; no reachable vulnerability. |
| `gitleaks detect --no-git --source . --config .gitleaks.toml --max-target-megabytes 2` | Exit 0 | "no leaks found"; scanned ~4.24 MB. Four files above 2 MB were skipped as configured (`.freebuff` cache artefacts and the prebuilt `watchman` binary); no project source was skipped. |
| Cross-build `GOOS=linux GOARCH=amd64 go build ./...` | Exit 0 | Build only (not executed). |
| Cross-build `GOOS=windows GOARCH=amd64 go build ./...` | Exit 0 | Build only (not executed). |
| Cross-build `GOOS=linux GOARCH=arm64 go build ./...` | Exit 0 | Build only (not executed). |
| Cross-build `GOOS=darwin GOARCH=amd64 go build ./...` | Exit 0 | Build only (not executed). |

Note: during validation the host's default Go build cache was slow while the IDE language server was active. Final Staticcheck, vet, tests, race, fuzz, cross-builds and govulncheck were run with an isolated `GOCACHE` and all exited 0. No check was skipped or weakened.

## 2. Fuzzing

New targets and affected existing targets were run with `-fuzztime=10s`:

| Target | Package | Result | Executions / duration |
|---|---|---|---|
| `FuzzHostnameValidation` | `internal/network` | PASS | 431,677 execs, 11.48s |
| `FuzzIPClassification` | `internal/network` | PASS | 861,504 execs, 11.21s |
| `FuzzDNSAnswerProcessing` | `internal/network` | PASS | 997,635 execs, 10.58s |
| `FuzzPolicyEvaluation` | `internal/network` | PASS | 636,859 execs, 11.19s |
| `FuzzRedirectDestinationValidation` | `internal/proxy` | PASS | 581,075 execs, 11.26s |
| `FuzzDestinationParsingAndDomain` (existing, affected by floor change) | `internal/destination` | PASS | 332,433 execs, 11.37s |
| `FuzzScanURLAndResponse` (existing, affected by DNS fail-closed change) | `internal/scanner` | PASS | 21,181 execs, 11.52s |

No crash, panic, invariant failure, or failing corpus entry was produced. Fuzz smoke is a bounded check, not exhaustive proof; the new targets are added to the `fuzz-smoke` target in `Makefile`.

Fuzz invariants checked include:
- non-overridable addresses are always internal and rejected by the default policy;
- zone identifiers are always non-overridable;
- the resolver never returns an address rejected by its own policy;
- non-overridable addresses are never allowed even with allow-private/policy allow callbacks;
- accepted redirects are only HTTP/HTTPS without userinfo, and cross-origin redirects drop credentials.

## 3. Benchmarks (`go test -bench=. -benchmem -benchtime=200ms ./internal/network`, Apple M2)

| Benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `BenchmarkClassifyIPv4` | 98.38 | 0 | 0 |
| `BenchmarkClassifyEmbeddedIPv6` | 368.9 | 224 | 9 |
| `BenchmarkPolicyCheck` | 193.9 | 160 | 5 |
| `BenchmarkResolveUncached` (validated A+AAAA) | 972.1 | 496 | 10 |
| `BenchmarkResolveCached` (TTL cache hit) | 359.2 | 168 | 5 |

Observations:
- IPv4 classification allocates nothing on the hot path.
- Embedded IPv6 transition classification tracks embedded IPv4 and allocates small slices for embedded results; measured under 0.4 µs on the M2 test host.
- Policy checking (including classification) is under 0.2 µs.
- Validated dual-stack resolution through the injected resolver is under 1 µs in this benchmark because it measures the resolver pipeline, not network latency. Real DNS latency is dominated by the system resolver and remains bounded by `ssrf.dns_timeout_seconds` / `dns.timeout_seconds`.
- Cached resolution is about 2.7× faster than uncached pipeline work in this microbenchmark. Caching is disabled by default in runtime scanner paths and must be enabled explicitly with bounded entries/TTL.

No performance claim is made for end-to-end proxy throughput beyond existing benchmarks; correctness and fail-closed behavior were prioritized.

## 4. Test coverage added

### `internal/network` (unit tests)
- `classify_test.go`: IPv4 and IPv6 boundary tables across every special-purpose range; IPv4-mapped IPv6; NAT64/6to4/Teredo/IPv4-compatible embedded IPv4; zone identifiers; malformed addresses; policy floor precedence; `net.IP` helper normalization.
- `resolve_test.go`: valid A+AAAA resolution; malformed answer rejection; oversized answer rejection; mixed public+private/metadata rejection; private explicit policy; metadata not waivable by allowlist; timeout, cancellation, NXDOMAIN, empty; TTL expiry with fake clock; cache bound/LRU; literal validation; 64-way concurrent resolution.
- `dial_test.go`: default blocks for private/metadata/loopback/IPv6/embedded forms/zone; legacy numeric spellings rejected; validated pinned dial; DNS change to metadata blocked without touching listener; mixed answers blocked; retry only across validated candidates; DNS timeout; TLS hostname/SNI preservation with pinned IP; local listener reachability only on valid dial.
- `fuzz_test.go`: five fuzz surfaces described above.
- `bench_test.go`: classification, policy, resolution (cached/uncached).

### `internal/network/security` (deterministic adversarial / integration tests)
- Local UDP DNS server (built with `golang.org/x/net/dns/dnsmessage`) and custom `net.Resolver` dialer to test wire answers, A+AAAA, rebinding, and NXDOMAIN without public DNS.
- Fetch proxy DNS rebinding + pinning test (resolver called exactly once; rebound metadata blocked on unpinned fallback).
- Mixed DNS answers blocked before any listener hit.
- Direct/encoded SSRF targets (loopback, integer/hex/octal/zone/IPv4-mapped/metadata/NAT64/6to4) return 403 and never reach local service.
- Redirect to loopback/metadata/IPv6 link-local/IPv4-mapped/userinfo/loop all refused; local secret server receives zero hits.
- Cross-origin redirect credential stripping integration test.
- DNS change during redirect chain still pinned (one lookup per hop; final server reaches expected fixture).
- Concurrent resolve/policy test (100 goroutines × 3 cases).
- Blocked pinned dial never reaches local listener.

### `internal/proxy`
- `redirect_test.go`: deterministic cross-origin credential stripping and scheme/userinfo rejection.
- `fuzz_test.go`: redirect destination validation fuzz target.

### Existing tests updated/affected
- `internal/destination` floor now consults `internal/network`; existing fuzz and floor tests pass.
- `internal/scanner` DNS fail-closed changes; existing SSRF/rebind/nested URL tests pass.
- `internal/proxy` dialer snapshot holder and redirect validation; existing DNS rebind, CONNECT/MITM/SNI, WebSocket tests pass.
- `internal/evidence/remote`, `internal/telemetry`, `internal/mcp/**`: all existing tests pass with hardened dialers/resolver.

## 5. Requirement-to-test mapping

| Phase 8 test group | Where covered |
|---|---|
| A — DNS rebinding | `TestProxyFetchPinsValidatedIPAndIgnoresDNSRebind`, `TestProxyFetchDNSChangeDuringRedirectChainStillPins`, `TestPinnedDialerConnectsOnlyToValidatedAddress`, `TestLocalDNSServerWireAnswersAndRebinding`, `TestResolveAllowsPrivateOnlyThroughExplicitPolicy` |
| B — IP classification | `TestIPv4ClassificationBoundaries`, `TestIPv6ClassificationAndEmbeddedIPv4`, `TestZoneIdentifierAndMalformedAddresses`, `TestAddressPolicyNeverWaivesFloor`, `TestAlternateIPAndEmbeddedIPv6Floor` |
| C — SSRF | `TestProxyFetchDirectAndEncodedSSRFNeverReachLocalService`, `TestProxyFetchRedirectToPrivateAndMetadataBlocked`, `TestPinnedDialerBlocksPrivateMetadataAndEncodings`, `TestLocalServiceNeverReachedByBlockedPinnedDial` |
| D — Connection pinning | `TestPinnedDialerConnectsOnlyToValidatedAddress`, `TestPinnedDialerRetriesOnlyValidatedCandidates`, `TestPinnedDialerPreservesTLSHostnameAndSNI`, `TestProxyFetchPinsValidatedIPAndIgnoresDNSRebind`, redirect pinning tests |
| E — Concurrency and reliability | `TestResolveTimeoutCancellationAndNXDOMAIN`, `TestResolverCacheRespectsTTLAndBounds`, `TestConcurrentResolveAndDialPolicy`, `TestResolveLiteralAndConcurrency`, full `go test -race ./...` |
| F — Integration | Local UDP DNS server, loopback HTTP/TLS servers, local syslog UDP socket, MCP/evidence/proxy integration tests; no external infrastructure |

## 6. Not performed / limitations

- The full `make fuzz-smoke` list (all historical fuzz targets) was not rerun end-to-end in this Phase 8 pass; all new targets plus the two existing targets affected by the changed destination/scanner logic were run for 10s each. Prior-stage fuzz results for untouched targets remain in repository history, not re-verified here.
- Cross-platform checks were compile-only; no runtime execution on Windows/Linux/other architectures.
- External independent security review was not performed (see `phase-8-security-review.md`).
- Benchmarks use a single machine and injected resolver; they do not measure wide-area DNS latency or full proxy throughput under load.
- No test relies on or verifies real cloud metadata endpoints or public DNS behavior.
