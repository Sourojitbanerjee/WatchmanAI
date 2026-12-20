# WatchmanAI Phase 8.5 Completion Report
## Resource Exhaustion Protection & Runtime Resilience

### 1. Executive Summary

Phase 8.5 hardened WatchmanAI against resource-exhaustion attacks, Slowloris/stalled-peer connections, decompression bombs, unbounded memory growth, and goroutine/file-descriptor leaks across configuration, runtime lifecycle, network proxy, streaming inspection, WebSocket mediation, DNS/dialing, scanner workloads, browser shield, MCP session tracking, and telemetry exporters.

---

### 2. Resource Inventory & Implemented Safeguards

#### 2.1 Configuration & Runtime Limits (`internal/config`, `internal/cli/runtime`)
- Added `RuntimeLimitsConfig` (`runtime_limits` in `internal/config/schema.go`, `defaults.go`, `validate.go`) with safe defaults and strict positive validation:
  - `max_concurrent_connections`: `2048`
  - `max_concurrent_http_requests`: `512`
  - `max_per_session_connections`: `64`
  - `max_header_bytes`: `65536`
  - `read_header_timeout_seconds`: `5`
  - `read_timeout_seconds`: `15`
  - `write_timeout_seconds`: `30`
  - `idle_timeout_seconds`: `120`
  - `shutdown_timeout_seconds`: `5`
  - `max_queued_work`: `1024`
  - `max_pending_evidence`: `10000`
- Added `limitListener` (`internal/cli/runtime/limit_listener.go`) wrapping TCP listeners with a bounded semaphore that releases connection slots via `sync.Once` on `Conn.Close()`.
- Wired `cfg.RuntimeLimits` into `srv`, `mcpSrv`, and `adminSrv` in `internal/cli/runtime/run.go` and `internal/cli/runtime/mcp.go`, and added `sync.WaitGroup` + `shutdownAll()` so an error on any listener shuts down all remaining servers cleanly without leaking listener FDs or goroutines.

#### 2.2 Connection & Session Isolation (`internal/killswitch`, `internal/session`)
- Added `NewConnRegistryWithLimits(maxConns, maxPerSession int)`, `RegisterBounded`, `Len`, `SessionLen`, `ErrConnLimitReached`, and `ErrSessionConnLimitReached` to `internal/killswitch/conn_registry.go`, tracking and decrementing per-session counts on `Unregister` and `CloseMatching`.
- Bounded `State.BindTools` in `internal/session/session.go` to `maxToolsPerSession = 4096` entries.
- Added `Store.PruneExpired() int` and `Store.StartReaper(ctx, interval)` for background stale-session eviction.

#### 2.3 Network Proxy, Streaming, WebSocket & Encoding (`internal/proxy`, `internal/wsutil`, `internal/httpstream`, `internal/responseencoding`)
- **TLS MITM Goroutine & Slot Leak Fix (`internal/proxy/forward.go`)**: Fixed `interceptTLSTunnel` where `singleConnListener.Accept()` previously blocked forever on `<-l.closed`. Added `ConnState` hook closing `ln` on `http.StateClosed`/`http.StateHijacked`, `defer ln.Close()`, `defer srv.Close()`, `10s` TLS handshake timeout, and `MaxHeaderBytes`/`ReadHeaderTimeout`/`ReadTimeout`/`WriteTimeout`/`IdleTimeout`.
- **HTTP Concurrency & Transport Pooling (`internal/proxy/proxy.go`, `internal/proxy/forward.go`)**: Added `httpSem` (`MaxConcurrentHTTPRequests`, failing closed with `429 Too Many Requests` + security decision event when saturated) and `newBoundedTransport` (`MaxIdleConns: 100`, `MaxIdleConnsPerHost: 16`, `MaxConnsPerHost: 64`, `ResponseHeaderTimeout`, `TLSHandshakeTimeout`, `IdleConnTimeout`). Removed the fixed `30s` `http.Client.Timeout` from `forwardHTTPRequest` so valid long-lived SSE streams are governed by `ResponseHeaderTimeout`, `StreamingInspection.IdleTimeoutSeconds`, and request context cancellation.
- **SSE Decompression Bomb & Allocation Bounds (`internal/proxy/sse_stream.go`, `internal/httpstream/stream.go`)**: Wrapped decoded SSE `resp.Body` with `io.LimitReader(resp.Body, maxTotal+1)` before `httpstream.NewSSEReader`, capped the `seen` dedup map at `1024` entries, and reused `bufio.NewWriter(w)` across events. Updated `httpstream.CopyBounded` to enforce a `10 MiB` default cap when `maxBytes <= 0`.
- **WebSocket Write Deadlines & Fragment Floods (`internal/proxy/websocket.go`, `internal/wsutil/wsutil.go`)**: Added `10s` `SetWriteDeadline` around client and upstream WebSocket frame writes. Added `MaxFragments` (default `DefaultMaxFragments = 1024`) to `wsutil.FragmentState` to block infinite 0-byte `OpContinuation` floods, and updated `FragmentState.Reset()` to release backing buffers `> 64 KiB`.
- **Response Encoding (`internal/responseencoding/responseencoding.go`)**: Aligned `DecodeResponse` with `DecodeRequestBody` to reject multiple `identity` tokens and mixed `identity`+compression headers, and close `resp.Body` on decoder creation errors.

#### 2.4 DNS, Dialing, Scanner, Shield, MCP & Telemetry (`internal/network`, `internal/scanner`, `internal/shield`, `internal/mcp`, `internal/telemetry`)
- **Cumulative Dial Timeout & DNS Singleflight (`internal/network/dial.go`, `internal/network/resolve.go`)**: Applied `PinnedDialer.Timeout` as a cumulative deadline across all candidate IPs instead of multiplying per-candidate timeouts, and added in-process singleflight coalescing in `SecureResolver.Resolve` for concurrent uncached lookups.
- **Scanner & Rate/Data Budget Bounds (`internal/scanner/`)**: Capped `RateLimiter.requests` and `DataBudget.records` at `4096` tracked domains and `4096` entries per domain; added `maxJSONWalkDepth = 128` in `extractJSONStringValues` (`decode.go`); capped unique nested `host:port` targets per URL at `16` in `checkNestedURLs` (`url.go`); added a `64`-slot `dnsSem` concurrency semaphore in `Scanner.LookupHost` (`dnsresolver.go`, `core.go`).
- **Browser Shield (`internal/shield/shield.go`)**: Enforced `cfg.MaxShieldBytes` in `Engine.Rewrite` and added `maxHTMLDepth = 128` recursion limit to `sanitizeHTMLNode` and `walkHTMLText`.
- **MCP Upstream Session Map (`internal/mcp/proxy_http.go`)**: Bounded `HTTPHandler.upstreamSessMap` at `4096` entries.
- **Telemetry Backoff Cancellation (`internal/telemetry/runner.go`)**: Made `Runner.deliver` retry backoff sleep cancellable on `<-r.stop` while still recording failure metrics on shutdown.

---

### 3. Adversarial Tests, Benchmarks & Verification

Added Phase 8.5 tests and benchmarks:
- `internal/killswitch/phase8_5_test.go`: `TestConnRegistryBoundedGlobalAndPerSession`, `TestConnRegistryBoundedConcurrentStress`
- `internal/session/phase8_5_test.go`: `TestSessionBindToolsBoundedAndReaperCleansExpired`
- `internal/cli/runtime/phase8_5_test.go`: `TestLimitListenerBoundsConcurrentConnectionsAndReleasesSlots`
- `internal/wsutil/phase8_5_test.go`: `TestFragmentStateZeroByteContinuationFloodBounded`, `TestFragmentStateResetReleasesLargeBuffer`
- `internal/network/phase8_5_test.go`: `TestSecureResolverSingleflightCoalescesConcurrentLookups`, `TestPinnedDialerCumulativeTimeoutAcrossCandidates`
- `internal/scanner/phase8_5_test.go`: `TestRateLimiterAndDataBudgetBoundedUnderDomainFlood`, `TestExtractJSONStringValuesDepthBounded`, `TestScannerLookupHostRespectsTimeoutUnderSemaphore`
- `internal/proxy/phase8_5_test.go`: `TestProxyHTTPSemaphoreSaturationFailsClosed`, `TestProxyGzipSSEDecompressionBombBounded`, `TestInterceptTLSTunnelDoesNotLeakGoroutinesOrSemSlots`, `BenchmarkProxyHealthz`
- `internal/shield/phase8_5_test.go`: `TestEngineRewriteMaxShieldBytesAndDeepHTML`
- `internal/telemetry/phase8_5_test.go`: `TestRunnerCloseCancelsRetryBackoffPromptly`

Verification results:
- `gofmt -l .`: clean
- `go vet ./...`: passed
- `go test -count=1 ./...`: all packages passed
- `go test -run '^$' -bench BenchmarkProxyHealthz -benchmem ./internal/proxy/...`: `440552` ops, `2875 ns/op`, `1434 B/op`, `20 allocs/op` (Apple M2, `darwin/arm64`)
