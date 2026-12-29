# WATCHMAN Product Transformation — Phase 00: Principal Engineer Repository Audit

- **Audit date:** 2026-12-29
- **Repository:** `github.com/Sourojitbanerjee/WatchmanAI`
- **Audited commit:** `74570bb` (`main`, clean working tree at audit start)
- **Release tags:** None (`git tag -l` is empty; pre-1.0 source-only repository)
- **Toolchain observed:** `go version go1.26.12 darwin/arm64`, Node `v22.21.1`
- **Scope:** Full read-only architecture, backend, frontend, security, deployment, CI, and product-readiness audit. No source code, website files, tests, or manifests were modified.
- **Audit type:** Internal engineering assessment based strictly on live source inspection, not documentation claims and not an independent third-party security audit.

---

## 1. Executive Summary

Watchman already possesses a remarkably strong, deeply engineered Go security core: **61 non-test Go source packages** (~55,511 lines of production Go, ~81,965 lines including tests and fuzz targets), minimal external dependencies (`gobwas/ws v1.6.0`, `cobra v1.10.2`, `golang.org/x/net v0.64.0`, `golang.org/x/text v0.44.0`, `gopkg.in/yaml.v3 v3.0.1`), an immutable safety floor, unified 6-rank decision precedence (`KILL_SWITCH` > `CONTAIN` > `BLOCK` > `REQUIRE_APPROVAL` > `WARN` > `ALLOW`), multi-transport mediation (Fetch, Forward HTTP, CONNECT, optional TLS MITM, WebSocket, MCP stdio/HTTP/SSE/WS, A2A), Ed25519-signed schema v2 receipts, hash-chained flight-recorder storage, offline & remote verification, and extensive static/race/fuzz/deployment CI pipelines.

Alongside that core sits a polished, honest **React 19 + Vite 8 + TypeScript 7** frontend in `website/` (~22,614 LOC across `.ts`/`.tsx`/`.css`) combining a marketing/documentation site with a lazy-loaded 8-view management console (`#/console/*`). Crucially, **the frontend makes zero network calls**—every console view renders hardcoded repository fixtures and client-side simulations, clearly labeled as `Fixture mode · No daemon connected`.

What prevents Watchman from being a usable standalone security product today is **not** its detection or enforcement engine. It is the missing **control-plane, persistence, observability, and onboarding layer** between the engine and developers:

1. **No unified persistent daemon/control plane:** `watchman run` runs a single foreground proxy/MCP/admin/metrics process, while `watchman mcp proxy` and `watchman exec` run as separate OS processes that cannot share an evidence directory (single-writer OS `flock` lock in `internal/flightrecorder/recorder.go`).
2. **Minimal, write-mostly Admin API:** `internal/enforce/admin_api.go` serves only 7 routes for kill switch, containment, and approvals, using a single shared static bearer token, plain HTTP, no `Host`/`Origin`/CORS handling, caller-supplied `actor`/`approver` strings, and no `limitListener` wrapper.
3. **No queryable event store or live event stream:** `flightrecorder` is an append-only JSONL hash chain on disk (64 MiB per-segment read cap; 100 MiB default cap), not an indexed query database. There is no SSE/WebSocket event feed, no pagination/search API, no session/agent inventory endpoint, and no policy read/validate/reload/dry-run API.
4. **Unwired runtime capabilities:** Hot reload (`Proxy.UpdateConfig`, `Engine.UpdateConfigWithActor`, `Inspector.UpdateConfig`), background session reaping (`session.Store.StartReaper`), and several validated `SessionProfiling` and `AdaptiveEnforcement` config fields exist in code/schema without runtime triggers or consumers.
5. **Pre-release & architectural blockers:** No versioned release tag/binary distribution, no independent security audit, open owner sign-off on High residual risks **R-01** (direct child sockets under default `sandbox.network_mode: inherit`) and **R-02** (opaque HTTPS CONNECT under default `tls_interception.enabled: false`), unverified Windows runtime behavior (**T-14**), and zero CI coverage for `website/`.

**Strategic conclusion:** Do **not** rewrite or replace the Go security engine. Wrap it with a minimal, additive, fail-closed **Watchman Daemon & Control Plane API** (local-first single-binary UX), pair it with a bounded read-only event projection index derived from the flight recorder, and incrementally connect the existing `website/` console via a typed API client with graceful offline/fixture fallback.

---

## 2. Existing Architecture Diagram

The diagram below depicts what **actually runs in the repository today**—separate CLI-launched processes sharing no IPC bus, with an OS-locked flight-recorder directory and a completely disconnected browser UI.

```mermaid
flowchart TB
    subgraph Browser["Browser (website/ — Zero Network Calls)"]
        Landing["Landing & Docs Site (/)"]
        Console["Console UI (#/console/*) — Fixture Mode"]
        Fixtures["Static Fixtures (consoleData.ts, demoScenarios.ts, networkPaths.ts)"]
        Fixtures --> Landing
        Fixtures --> Console
    end

    subgraph Agents["AI Agents & Local Tools"]
        HTTPClient["HTTP / Fetch / WS Client"]
        MCPClient["MCP Client (stdio / HTTP / WS)"]
        Subproc["Supervised Command (watchman exec)"]
    end

    subgraph RunProc["Process A: watchman run (internal/cli/runtime/run.go)"]
        ProxySrv["srv: proxy.Proxy (default 127.0.0.1:8888, HTTP, limitListener)"]
        MCPSrv["mcpSrv: mcp.HTTPHandler (--mcp-listen, HTTP, limitListener)"]
        AdminSrv["adminSrv: enforce.AdminHandler (kill_switch.listen, HTTP, NO limitListener)"]
        MetricsSrv["telemetry.Telemetry (/metrics, metrics_listen, HTTP)"]
        Engine["enforce.Engine (KillSwitch, Containment, Approvals, Sessions, Telemetry)"]
        Scanner["scanner.Scanner + reqpolicy + protocol + shield + normalize"]
        ProxySrv --> Scanner
        ProxySrv --> Engine
        MCPSrv --> Scanner
        MCPSrv --> Engine
        AdminSrv --> Engine
        Engine --> MetricsSrv
    end

    subgraph SeparateProcs["Separate Processes (Cannot Share Evidence Dir Lock)"]
        MCPStdio["Process B: watchman mcp proxy (stdio/bridge/HTTP)"]
        ExecProc["Process C: watchman exec (-- COMMAND)"]
    end

    subgraph Storage["Local Filesystem State (Single-Writer OS Lock)"]
        FR["flightrecorder (segments/seg-XXXXXX.jsonl, checkpoints.jsonl, manifest.json, recorder.lock)"]
        Queue["evidence/remote Queue (durable delivery state)"]
        ApvFile["approvals.json (0600, optional)"]
        Baseline["MCP Persistent Tool Baseline (JSON)"]
        YAML["watchman.yaml + Rule Bundles + Ed25519 Keys"]
    end

    subgraph External["External Systems"]
        Upstreams["External APIs / MCP Servers (Pinned Dialer)"]
        RemoteSink["Remote Evidence Sinks (HTTPS / Webhook / S3 PUT)"]
        SIEM["Telemetry Exporters (Webhook / Syslog / Splunk / Elastic)"]
    end

    HTTPClient --> ProxySrv
    MCPClient --> MCPSrv
    MCPClient --> MCPStdio
    Subproc --> ExecProc

    CLIAdmin["CLI: watchman killswitch / contain / approve"] -->|"Bearer HTTP (Pinned Dialer)"| AdminSrv
    CLIHealth["CLI: watchman health (Offline File Probe Only)"] -.-> FR
    CLIEvidence["CLI: watchman evidence verify / inspect / export (Offline Read)"] --> FR

    Engine --> FR
    Engine --> Queue
    Engine --> ApvFile
    MCPSrv --> Baseline
    YAML -.->|"Startup load only (no SIGHUP/API reload)"| RunProc
    ProxySrv --> Upstreams
    MCPSrv --> Upstreams
    Queue --> RemoteSink
    MetricsSrv --> SIEM

    Console -.->|"Not connected (no API client, no CORS, no read API)"| AdminSrv
```

---

## 3. Backend Package Inventory

All **61** Go packages containing non-test `.go` files (excluding `internal/network/security`, which contains only `security_test.go`, and `internal/integration`, which contains only e2e tests).

### 3.1 Entrypoint & CLI Layer (13 packages)

| Package | Non-test files | Responsibility & Key Symbols | Product / Audit Notes |
|---|---:|---|---|
| `cmd/watchman` | 1 | `main()` invokes `cli.Execute()` and maps exit codes via `cliutil.ExitCodeOf`. | Clean 20-line entrypoint. |
| `internal/cli` | 4 | Cobra root command wiring (`RootCmd()`), `explain`, `skill-scan`, `version`, `guardGroupingCommands`. | Registers 22 top-level commands; rejects unknown positional args on grouping parents. |
| `internal/cli/canary` | 1 | `watchman canary` — generates synthetic tripwire canary-token configs. | Standalone helper. |
| `internal/cli/diag` | 3 | `watchman check`, `watchman health`, `watchman test` (deterministic vectors). | `health` (`diag/health.go`) is strictly **offline** (file/key/queue probe); never probes a live daemon. |
| `internal/cli/evidence` | 3 | `evidence record/verify/inspect/export/status/sinks/delivery-status/verify-remote`. | Offline forensic tooling; `inspect` reads linearly via `evidence.VerifyPath`. |
| `internal/cli/generate` | 1 | `watchman generate config --preset <name>`. | Writes starter YAML configs from embedded presets. |
| `internal/cli/presets` | 1 | `watchman presets` — lists embedded presets in `configs/`. | Reads `configs/embed.go`. |
| `internal/cli/rules` | 2 | `rules status/list/verify/install/remove/reset-freshness/schema`. | Signed rule-bundle lifecycle management. |
| `internal/cli/runtime` | 11 | `run`, `mcp` (`scan`/`baseline`/`proxy`), `tls` (`init`/`show-ca`), `killswitch`, `contain`, `approve`, `exec`, `sandbox probe`, `admin_client.go`, `limit_listener.go`. | `StartServer` (`run.go`) starts up to 3 `http.Server`s (+1 metrics server in `telemetry`). No SIGHUP handler, no `limitListener` on `adminLn` (`run.go:264`). |
| `internal/cli/scan` | 1 | `watchman scan [path...]` — static file/directory inspection. | Reuses `internal/filescan`. |
| `internal/cli/signing` | 1 | `signing keygen/sign/verify/fingerprint`. | Purpose-bound Ed25519 key utilities. |
| `internal/cli/telemetry` | 1 | `telemetry status` — offline metrics & exporter config report. | **Only package with zero test files.** Contains IPv6/wildcard bug in `isLoopbackListen` (`telemetry.go:155`). |
| `internal/cliutil` | 6 | Config discovery, Unix/other permission checks, exit codes, `WATCHMAN_HOME`, build metadata (`Version`, `BuildDate`, `GitCommit`, `GoVersion`). | Shared CLI helpers. |

### 3.2 Core Policy, Configuration & Detection (16 packages)

| Package | Non-test files | Responsibility & Key Symbols | Product / Audit Notes |
|---|---:|---|---|
| `internal/config` | 11 | YAML schema (`schema.go`), strict loader (`load.go`), defaults (`defaults.go`), validation (`validate.go`, `remote_validate.go`, `validate_telemetry.go`), canonical policy hashing (`canonical.go`, `policy_integrity.go`), DLP patterns (`dlp_patterns.go`), file security checks. | Rejects unknown YAML keys, strict mode with `enforce: false`, conflicting token sources. Several validated fields are unused at runtime (see §9). |
| `internal/decision` | 1 | Unified `Decision`, 6-state `Verdict`, `ActionContext`, `BoundaryAdapter`, `EnforcementAdapter` and `EvidenceRecorder` interfaces. | Clean decoupling contract between scanners, transports, and enforcement. |
| `internal/blockreason` | 1 | Canonical machine-readable block reason codes, severity, retry hints, `WriteJSONError`. | Consistent error taxonomy across transports. |
| `internal/finding` | 1 | Unified redacted detection `Finding` struct with `Immutable` safety-floor flag. | Prevents raw secret leakage in findings. |
| `internal/scanner` | 17 | Deterministic detection engine: URL/SSRF (`url.go`, `dnsresolver.go`, `core.go`), DLP (`dlp_text.go`, `env_secrets.go`, `canary.go`, `sigv4.go`), encoding decoder (`decode.go`), entropy (`entropy.go`, `content_entropy.go`), prompt/response injection (`prompt_response.go`), crypto-address validators (`address_validators.go`, `keccak.go`, `validators.go`), rate limiting (`ratelimit.go`), data budget (`databudget.go`), remediation hints. | Core IP—**preserve intact**. `exempt_domains` preserves core prompt-injection floor (F9.3-01 fixed). |
| `internal/destination` | 7 | Canonical target parsing, alternate IP notations, domain matching, embedded URL checks, safety-floor address blocking, resolved snapshots. | Strong SSRF foundation. |
| `internal/normalize` | 4 | Unicode/homoglyph/encoding normalization pipelines for DLP and matching. | Defeats obfuscation tricks. |
| `internal/seedprotect` | 2 | BIP-39 mnemonic seed-phrase detector with embedded `english.txt` wordlist. | Deterministic secret-category protection. |
| `internal/filescan` | 1 | Invisible Unicode, bidi control chars, AI instruction-file scanning. | Powers `watchman scan`. |
| `internal/skillscan` | 7 | Local agent skill inventory, script inspection, combo analysis, walker, persistent lock. | Powers `watchman skill-scan`. |
| `internal/media` | 1 | JPEG/PNG metadata stripping and media helpers. | Bounded content hygiene. |
| `internal/shield` | 1 | Structural HTML and SVG sanitization ("Browser Shield") and hidden-trap extraction. | Used by `/fetch` (`proxy.go:568`). |
| `internal/reqpolicy` | 1 | Declarative HTTP route, method-override, GraphQL, discriminator policy matcher. | Compiled atomically into `proxyPolicySnapshot`. |
| `internal/rules` | 13 | Signed rule bundle parsing (`bundle.go`), keyring, freshness anti-rollback, schema contract, merge, atomic transactions. | Signed bundle extensibility already exists! |
| `internal/redact` | 1 | Secret-safe redaction for URLs, headers, and log strings (`SanitizeLogString`, `URL`). | Used consistently across audit/admin/evidence. |
| `internal/jsonscan` | 3 | Strict JSON duplicate-key/folded-key rejection (`ValidateFoldedKeys`, `DecodeStrict`), nesting & numeric checks. | Strong anti-smuggling parser. |

### 3.3 Transport, Protocol & Network Mediation (13 packages)

| Package | Non-test files | Responsibility & Key Symbols | Product / Audit Notes |
|---|---:|---|---|
| `internal/network` | 3 | DNS resolution (`resolve.go`), IP classification (`classify.go`), pinned dialer (`PinnedDialer`). | Reduces DNS-rebinding TOCTOU. No DoH/DoT client. |
| `internal/egress` | 3 | Auditable 27-path egress registry (`registry.go`), call-site checks (`callsites.go`, `check.go`). | Verified: 18 `FULLY_ENFORCED`, 3 `PARTIALLY_ENFORCED`, 3 `UNPROTECTED`, 3 `UNSUPPORTED`. |
| `internal/protocol` | 1 | Strict HTTP/1.x and HTTP/2 request/response semantic framing guard (`ValidateRequest`, `ValidateResponse`). | Guards `Proxy`, `AdminHandler`, and `mcp.HTTPHandler`. |
| `internal/httpstream` | 2 | Bounded HTTP response copying and SSE `RollingWindow` cross-event inspection. | Default window 512 bytes; cannot retract already-forwarded bytes. |
| `internal/responseencoding` | 1 | Safe `Content-Encoding` negotiation (`RequestIdentity`) and bounded body decoding. | Mitigates zip-bomb/decompression DoS. |
| `internal/wsutil` | 1 | RFC 6455 WebSocket fragment reassembly and frame header validation. | Shared across WS proxy and MCP WS bridge. |
| `internal/certgen` | 1 | Local ECDSA P-256 CA generation/persistence and leaf cert cache for TLS MITM. | Hot reload cannot swap CA/cache settings (`proxy.go:228`). |
| `internal/proxy` | 7 | `Proxy`: `/fetch`, forward HTTP, CONNECT, optional TLS MITM (`forward.go`, `sni.go`), SSE (`sse_stream.go`), WebSocket (`websocket.go`), pinned dialer (`dialer.go`), inspection pipeline (`pipeline.go`). | Exposes `UpdateConfig` (atomic snapshot swap), but no runtime trigger exists. |
| `internal/mcp` | 6 | `Inspector` (`inspect.go`), `CardBaseline` / A2A (`a2a.go`), `HTTPHandler` & HTTP bridge (`proxy_http.go`), stdio subprocess proxy (`proxy_stdio.go`), WS bridge (`proxy_ws.go`), `RequestTracker` (`tracker.go`). | `HTTPHandler` enforces Host allowlist, Origin check, SHA-256 constant-time bearer auth. |
| `internal/mcp/a2amethods` | 1 | Canonical inventory of A2A protocol methods. | Supporting package. |
| `internal/mcp/chains` | 1 | Multi-step tool-invocation sequence & salted-hash taint tracking (`Matcher`, `builtInPatterns`). | Per-session in-memory only; max 4,096 sessions, 128 calls/session, 256 taint hashes/session. |
| `internal/mcp/jsonrpc` | 1 | Strict JSON-RPC 2.0 parsing, schema-key alias rejection, error response builder. | Fails closed on malformed frames. |
| `internal/mcp/policy` | 1 | Deterministic MCP tool-call policy evaluation. | Supports `allow`/`warn`/`ask`/`block`. |
| `internal/mcp/tools` | 1 | Tool poisoning detection, canonical hashing, persistent tool baseline (`PersistentToolBaseline`). | Keyed by operator-supplied target string (not cryptographic server identity). |
| `internal/mcp/transport` | 5 | Bounded JSON-RPC framing across stdio, HTTP client, SSE reader, WS client, timeouts. | Note: `internal/mcp` has 7 subpackages total (6 children listed above + root = 7). |

*(Correction check: counting `internal/mcp` + its 6 subpackages gives 7 packages, so §3.3 has **15** packages total; full sum across §§3.1–3.5 = `13 + 16 + 15 + 7 + 10 = 61` packages.)*

### 3.4 Enforcement, Containment & Process Supervision (7 packages)

| Package | Non-test files | Responsibility & Key Symbols | Product / Audit Notes |
|---|---:|---|---|
| `internal/enforce` | 2 | `Engine` (`engine.go`): unified monotonic precedence, policy reload (`UpdateConfigWithActor`), evidence recording & F22-06 correction receipts. `AdminHandler` (`admin_api.go`): 7 HTTP endpoints. | Strong precedence engine. `AdminHandler` has auth/exposure/API-surface gaps detailed in §4 & §7. |
| `internal/killswitch` | 2 | Global (`config`, `api`, `signal`, `sentinel`), per-agent, and per-session kill switches + shared `ConnRegistry`. | Masks session target in `Status()` (`killswitch.go:608`). |
| `internal/containment` | 1 | Soft/hard per-session & per-agent containment, adaptive escalation hooks, auto-expiry, connection teardown. | Masks session IDs in `AdminHandler` list responses—breaking release correlation by returned ID (see §4). |
| `internal/approval` | 2 | Single-use SHA-256-bound `REQUIRE_APPROVAL` lifecycle (`pending`/`approved`/`consumed`/`denied`/`expired`), optional 0600 JSON persistence, TTY helper (`tty.go`). | Refuses replay, expiry, binding mismatch; invalidates grants on policy-hash change. |
| `internal/session` | 1 | Bounded, TTL-expiring thread-safe `Store` (default 256 sessions, 30m TTL), agent binding, threat score, tool inventory binding. | `StartReaper()` (`session.go:420`) is **never called** anywhere in production code. |
| `internal/process` | 8 | Cross-platform subprocess supervision, process-group kill, env sanitization (`SanitizeEnv`), workspace validation, `ProbeCapabilities()`, Darwin Seatbelt / Linux `CLONE_NEWNET` / Windows Job Objects. | Honest capability reporting. Linux lacks Landlock/seccomp/userns; Windows runtime untested (T-14). |
| `internal/audit` | 1 | Structured secret-safe JSON/text logger (`Logger`) with `maskSessionID`. | Write-only stream (stdout/stderr/file); not indexed or queryable via API. |

### 3.5 Evidence, Cryptography, Telemetry & Security Utilities (10 packages)

| Package | Non-test files | Responsibility & Key Symbols | Product / Audit Notes |
|---|---:|---|---|
| `internal/receipt` | 2 | Canonical schema v2 (and legacy v1 verify) receipts, Ed25519 signing, `EvidenceMetadata` finalization (F22-06). | Strong cryptographic format. Streaming/inspection markers still stored in `Reason` text rather than structured fields. |
| `internal/flightrecorder` | 8 | Append-only hash-chained segments (`seg-XXXXXX.jsonl`), `checkpoints.jsonl`, `manifest.json`, lifetime OS file lock (`recorder.lock`), diagnostic `recorder.lease`. | **Single-writer lock** prevents concurrent processes sharing a dir. `reloadStateLocked()` reads entire segment chain linearly (64 MiB cap). |
| `internal/evidence` | 4 | Offline verifier (`VerifyPath`, `VerifyRemote`), comparison (`remote_compare.go`), JSON/JSONL exporter (`export.go`). | Five-state classification (`VALID`/`INVALID`/`INCOMPLETE`/`UNTRUSTED`/`UNSUPPORTED`). |
| `internal/evidence/remote` | 7 | Durable delivery queue (`queue.go`), async/fail-closed `Forwarder` (`forwarder.go`), HTTPS/Webhook/S3 PUT sink (`httpsink.go`), AWS SigV4 (`sigv4.go`), endpoint guard (`guard.go`), fetch (`fetch.go`). | Durable queue is delivery state only, not queryable event storage. Receiver-side immutability not verified. |
| `internal/evidence/sink` | 1 | Modular `Sink` interface, `Record` envelope, `Ack` contract. | Clean extensibility boundary. |
| `internal/signing` | 3 | Ed25519 keygen, purpose-bound keyfiles (`PurposeReceiptSigning`), SHA-256 fingerprints. | Strong cryptographic hygiene. |
| `internal/telemetry` | 6 | Prometheus registry (`metrics.go`), HTTP `/metrics` server (`telemetry.go`), bounded in-memory event fan-out (`runner.go`), Webhook/Syslog/Splunk/Elastic exporters (`exporters.go`). | Process-local metrics; in-memory exporter queue (no spool). Raw-string `ConstantTimeCompare` at `telemetry.go:217`. OTLP rejected. |
| `internal/atomicfile` | 1 | Crash-safe atomic temp-write + rename helper. | Used for lease, manifest, approvals, baselines. |
| `internal/secperm` | 3 | Cross-platform file permission checks (POSIX on Unix, no-op on Windows). | Documented Windows ACL responsibility. |
| `internal/securefile` | 4 | Bounded, symlink-rejecting file reads (`open_unix.go`, `open_windows.go`, `open_other.go`). | Defends token/config/key reads against symlink swaps. |

*(Package count check: `13 + 16 + 15 + 7 + 10 = 61` packages — matches all 61 non-test Go source directories.)*

*(Embedded config package note: `configs/embed.go` embeds the 7 YAML presets into the binary; `configs/` is outside `internal/` and `cmd/`.)*

---

## 4. Existing API Inventory

Watchman starts up to **4 separate plain-HTTP listeners** inside `watchman run` (`internal/cli/runtime/run.go` + `internal/telemetry/telemetry.go`). **None terminate TLS directly**, **none send CORS headers**, and **none expose read/query endpoints for events, receipts, sessions, agents, policies, or runtime configuration**.

### 4.1 Proxy Mediation Listener (`proxy.Proxy`, default `127.0.0.1:8888`)

Source: `internal/proxy/proxy.go:307-340`, `internal/cli/runtime/run.go:188-228` (`newLimitListener` applied).

| Route / Method | Auth | Behavior |
|---|---|---|
| `GET /healthz`, `GET /health` | None | Static `{"status":"ok","service":"watchman"}` (no subsystem/readiness details). |
| `GET /fetch?url=...`, `POST /fetch` | None | Mediated URL fetch with SSRF/DLP/injection/Browser Shield inspection; returns JSON with redacted URL and sanitized body. |
| `CONNECT host:port` | None | Forward tunnel (opaque by default, or MITM TLS when `tls_interception.enabled: true`). Emits `X-Watchman-Inspection-Scope`. |
| Absolute-URI HTTP (`*`) | None | Forward HTTP proxy with request/response scanning and 3xx redirect pre-checks. |
| `Upgrade: websocket` | None | RFC 6455 bidirectional text-frame inspection proxy; strips compression. |

### 4.2 Administrative Control API (`enforce.AdminHandler`, optional `kill_switch.listen` / `--admin-listen`)

Source: `internal/enforce/admin_api.go:65-406`, `internal/cli/runtime/run.go:261-279` (**NOT wrapped in `newLimitListener`**).

All endpoints require `Authorization: Bearer <token>` matching the single global `kill_switch.api_token` (SHA-256 + `subtle.ConstantTimeCompare`). Returns `503` if token absent, `401` if missing/invalid, `429` after 10 failures / 5 min / IP. Body limit 16 KiB with strict duplicate/folded-key JSON decoding.

| Method & Path | Purpose | Notable Gaps / Bugs |
|---|---|---|
| `GET /api/v1/killswitch/status` | Global, per-agent, and per-session kill-switch state. | Masks session `Target` (`killswitch.go:608`). No timestamp/history. |
| `POST /api/v1/killswitch` | Toggle `global`, `agent`, or `session` kill switch. | `actor` is caller-supplied string; requires full unmasked session ID for `session` scope. |
| `GET /api/v1/containment` | List active soft/hard containment records. | Truncates `Target` for `session` scope (`admin_api.go:281-285`), making returned IDs **unusable** for release! |
| `POST /api/v1/containment/contain` | Apply soft/hard containment with TTL. | `actor` is caller-supplied. |
| `POST /api/v1/containment/release` | Release containment by exact `scope` + `target`. | Fails to match truncated session IDs returned by `GET /api/v1/containment`. |
| `GET /api/v1/approvals?status=...` | List approval requests (redacts `ConfirmCode`, truncates `SessionID`). | No pagination, no search, no SSE push for new pending requests. |
| `POST /api/v1/approvals/{id}/approve` | Grant single-use approval. | `approver` is caller-supplied string (weak non-repudiation); no RBAC or 2FA/step-up. |
| `POST /api/v1/approvals/{id}/deny` | Deny pending approval. | Same single-token/caller-supplied-identity limitation. |

### 4.3 MCP Streamable HTTP Listener (`mcp.HTTPHandler`, optional `--mcp-listen` + `--mcp-upstream`)

Source: `internal/mcp/proxy_http.go:406+`, `internal/cli/runtime/run.go:230-258` (`newLimitListener` applied).

| Route / Method | Auth | Controls |
|---|---|---|
| `POST` / `GET` / `DELETE` MCP endpoints | Optional bearer on loopback; **required** bearer file on non-loopback (`validateMCPListenerExposure`). | `Host` allowlist (`localhost`, IP literals, explicit extra hosts), `Origin` check (same-origin or `--allowed-origins`), SHA-256 constant-time token comparison. |

### 4.4 Telemetry Metrics Listener (`telemetry.Telemetry`, optional `metrics_listen`)

Source: `internal/telemetry/telemetry.go:180-226`.

| Route / Method | Auth | Controls / Gaps |
|---|---|---|
| `GET /metrics` | Optional on loopback; required bearer token + `metrics_allow_remote: true` off loopback. | Prometheus text format (20 metric families). Token compare uses raw byte strings (`telemetry.go:217`) instead of SHA-256 digests. No `limitListener`. |

### 4.5 Missing APIs Required for a Standalone Product

Watchman currently has **no HTTP API** for any of the following:
- Runtime status/readiness/info (version, build, uptime, policy hash, mode, active listeners, storage health, platform caps).
- Events & audit history query/search/pagination (by time range, verdict, agent, session, transport, reason code).
- Live event streaming (SSE or WebSocket push for decisions, approvals, containment, kill switch).
- Evidence inspection, hash-chain verification trigger, receipt lookup by ID/seq, export download, remote verification status & queue stats.
- Active session and agent inventory (list sessions, threat score, escalation level, bound tools, `ConnRegistry` counts, per-agent stats).
- Policy & config management (view active redacted config, list presets, diff, schema validation, dry-run URL/payload/tool simulation, atomic hot-reload, rollback history, rule-bundle management).
- Multi-user auth, login/logout, CSRF protection, RBAC roles, API key lifecycle, or audit trail of authenticated operator identity.

### 4.6 CLI Admin Client (`internal/cli/runtime/admin_client.go`)

`watchman killswitch`, `watchman contain`, and `watchman approve` communicate with `AdminHandler` using `network.PinnedDialer` (allowing private IPs while blocking metadata/link-local/multicast), `Proxy: nil`, TLS 1.2+, and redirects disabled. As noted in `internal/egress/registry.go:1054` (`cli.admin_client.http`), client invocations are classified `PARTIALLY_ENFORCED` because the CLI does not emit its own flight-recorder receipt.

---

## 5. Frontend Component Inventory

Location: `website/` — React `19.3.1`, Vite `8.4.5`, TypeScript `7.1.2`, CSS Modules (`camelCaseOnly`), `oxlint 1.99.0`, Motion `15.0.3`, GSAP `3.15.1` + Lenis `1.3.32`, Three.js `0.188.0`, OGL `1.0.11`, Lottie `5.13.0`, Lucide React `1.95.0`.

- **Lint status at audit time:** `oxlint -c .oxlintrc.json src vite.config.ts` → **0 warnings, 0 errors** (61 files, 171 rules, 324ms).
- **CI integration:** **None** — zero GitHub Actions workflows build, typecheck, lint, or test `website/`.
- **Routing:** Pure hash-based state toggle in `website/src/App.tsx` (`/` marketing site vs `#/console` / `#/console/<view>`). Event selection (`consoleEventId`) is **not encoded in the hash**, so page refresh drops the selected event.

### 5.1 App Shell & Layout (`src/components/layout/`, `src/styles/`)

| Component / File | Purpose | Notes |
|---|---|---|
| `src/App.tsx` | Dual-surface switcher, lazy loads `ConsoleApp`, Cmd+K shortcut, `CurtainTransition`, Lenis init on marketing site. | Clean separation; no router library or API provider/context. |
| `src/main.tsx` | React 19 root, `<MotionConfig reducedMotion="user">`, `<LazyMotion features={domMax} strict>`, imports 3 `@fontsource-variable` fonts. | Only loads Inter Tight, Inter (opsz), JetBrains Mono despite 9 font packages in `package.json`. |
| `layout/SiteHeader.tsx` | Sticky glass header, scroll progress bar, IntersectionObserver active nav highlight, Console button, Cmd+K button, mobile toggle. | Responsive breakpoint `68rem`. |
| `layout/MobileNavDrawer.tsx` | Animated slide-down mobile nav drawer with scroll lock (`lockPageScroll`). | Clean a11y + ESC handling. |
| `layout/SiteFooter.tsx` | Footer with repo links, scroll progress indicator, Console CTA. | Responsive breakpoints `63.99rem` / `39.99rem`. |
| `styles/tokens.css`, `base.css`, `layout.css` | Smoked-obsidian dark theme + `[data-surface='archival']` light evidence theme, 6 CVD-safe verdict hues, spacing/radius/typography tokens, reduced-motion overrides. | Version comment drift (`v6.0` header vs `v7.2` typography vs `v7.0` App.tsx vs `v7.6` commit message). |

### 5.2 Landing Page Sections (`src/components/sections/` — 12 components + diagrams)

| Component | LOC | Purpose |
|---|---:|---|
| `HeroSection.tsx` + `HeroBoundaryPreview.tsx` | 150 + 306 | Hero copy, OGL shader backdrop (`OglAuraCanvas`), interactive 4-stage pipeline preview (`ALLOW`/`WARN`/`BLOCK` fixtures). |
| `SecurityDemoSection.tsx` | 822 | Interactive 7-scenario walkthrough (action → inspection → policy → decision → receipt v2 placeholder). Explicitly states browser-only. |
| `ArchitectureSection.tsx` + `ArchitectureDiagram.tsx` | 193 + 368 | Multi-layer boundary pipeline SVG + 6-rank precedence explanation. |
| `CapabilitiesSection.tsx` | 352 | Filterable capability matrix (`implemented`, `opt-in`, `partial`, `conditional`) + explicit "not implemented" list (including OTLP). |
| `NetworkSecuritySection.tsx` + `NetworkBoundaryDiagram.tsx` | 344 + 155 | Explains routed vs opaque CONNECT vs bypass modes, 27-path registry breakdown. |
| `EvidenceSection.tsx` | 425 | Light "archival" surface explaining receipt v2, 5 verification statuses, 6 remote assurance levels. |
| `IntegrationsSection.tsx` | 354 | Supported protocols/integrations + explicit exclusions (no editor extension/SDK). |
| `DocsSection.tsx` | 325 | Quick-start snippet and categorized GitHub blob links to `docs/`. |
| `ClosingSection.tsx` | 183 | Final CTA to GitHub and Console UI. |

### 5.3 Management Console (`src/components/console/` — 7 TSX + 2 CSS modules)

| Component | LOC | Capabilities | Responsive Breakpoints |
|---|---:|---|---|
| `ConsoleApp.tsx` | 266 | Persistent sidebar (3 nav groups, 8 views), mobile drawer, breadcrumb top bar, `Fixture mode` badge, Cmd+K trigger, animated view transitions. | `62rem` (drawer), `39.99rem` (compact chip). |
| `ConsoleOverview.tsx` | 655 | 4 KPI spotlight cards, 6-state verdict matrix linking to filtered Events, GSAP DrawSVG precedence sequence plot (Seq 01–09), 27-cell discrete egress coverage bar, top-7 fixture table, platform isolation summary. | Inherits `ConsoleViews.module.css` (`78rem`, `62rem`, `39.99rem`). |
| `SecurityEventsView.tsx` | 299 | Search, transport dropdown, 6-verdict filter chips, sortable columns, row density toggle, side Event Inspector with sanitized payload & placeholder receipt v2. | Responsive split collapses via CSS grid media queries. |
| `PolicyDecisionsView.tsx` | 169 | Client-side precedence simulator (kill switch, containment, safety floor, `enforce`, YAML action), precedence ladder highlight, immutable safety-floor table. | 2-col grid collapses at mobile breakpoints. |
| `AgentActivityView.tsx` | 175 | 4 simulated `ConnRegistry` stream slots, local state Contain/Release & Kill/Restore toggles, Simulate Global `KILL_SWITCH` button, explicit "Simulation only" banner. | Scrollable table wrapper with `data-lenis-prevent`. |
| `AuditAndRemoteViews.tsx` | 285 | `AuditEvidenceView`: interactive `Intact` / `Tamper seq 2` / `Remote fail correction` (F22-06) modes, diagnostic `recorder.lease` snippet, 5 verification outcomes, CLI copy snippet. `RemoteVerificationView`: 6 assurance levels table, 6 supported sinks table, `evidence_metadata` v1 JSON example. | Responsive grids & scrollable tables. |
| `ConfigAndSystemViews.tsx` | 242 | `ConfigurationView`: switcher over verbatim core excerpts of all 7 `configs/*.yaml` presets + CLI generate/check snippet. `SystemStatusView`: pre-1.0 status cards, platform isolation table, filterable 27-path egress registry matching `internal/egress/registry.go`. | Responsive grids & filter chips. |

### 5.4 UI Primitives, Data Modules, Hooks & Libraries

- **UI primitives (`src/components/ui/` — 20 modules):** `BoundaryFieldCanvas`, `Button`, `CodeBlock`, `CommandPalette` (384 LOC, full keyboard nav & scroll lock), `CurtainTransition`, `GlassSurface`, `LottieSeal`, `MotionEffects` (`CrosshairRow`, `KineticPill`, `RollingText`, `ScrambleLabel`, `ScrollRail`, `SlidingNumber`, `SpotlightCard`), `OglAuraCanvas`, `Reveal`, `SectionShell`, `TextReveal`, `ThreeBoundaryScene`, `ThreeBoundaryStage`, `ThreeCapabilityCore`, `VerdictBadge`, `WatchmanMark`. Heavy WebGL stack (Three.js + OGL + Lottie + GSAP + Motion) is cleanly chunked in `vite.config.ts`.
- **Data modules (`src/data/` — 11 files):** `architecture.ts`, `capabilities.ts`, `consoleData.ts` (658 LOC — core fixture ledger, simulated sessions, safety-floor invariants, 7 preset excerpts, 4 platform rows), `demoScenarios.ts` (602 LOC — 7 scenarios with placeholder hashes/signatures), `documentation.ts`, `evidence.ts`, `heroPreview.ts`, `integrations.ts`, `lottieSeals.ts`, `navigation.ts`, `networkPaths.ts` (verified 1:1 match against `internal/egress/registry.go`'s 27 paths).
- **Hooks & libs:** `useCopyToClipboard.ts`, `useScrolled.ts`, `cn.ts`, `gsapEngine.ts` (Lenis + ScrollTrigger + ref-counted `lockPageScroll`), `motion.ts`, `syntax.ts`.

---

## 6. Functional vs. Simulated Feature Matrix

Every interactive feature across `website/` and the backend is classified strictly by what **actually executes against real Watchman code today**.

| Feature / Surface | Location | Status | Reality Check |
|---|---|---|---|
| Landing page, navigation, responsive drawer, Command Palette | `website/src/App.tsx`, `SiteHeader.tsx`, `CommandPalette.tsx` | **Functional (Static UI)** | Works fully in-browser; Cmd+K search, copy-to-clipboard, hash nav, reduced motion all work. |
| Interactive 7-scenario security walkthrough | `SecurityDemoSection.tsx`, `demoScenarios.ts` | **Simulated / Hardcoded Fixture** | Steps through 7 static TypeScript objects; receipt hashes/sigs are `"example-placeholder-not-real-sha256"`. Does not call `watchman check` or proxy. |
| Console: Overview KPIs & Egress Coverage | `ConsoleOverview.tsx`, `networkPaths.ts` | **Hardcoded Static Metadata** | 27 paths (18/3/3/3) accurately match `internal/egress/registry.go`, but `66.7%` and `18 of 27 paths` are hardcoded literals, not live API data. |
| Console: Evaluation Precedence Sequence chart | `ConsoleOverview.tsx`, `consoleData.ts` | **Hardcoded Fixture** | Plots 7 static demo fixtures + 2 modelled lifecycle illustrations (`session-contain-modelled`, `kill-switch-modelled`). |
| Console: Security Events table, filter, sort, inspector | `SecurityEventsView.tsx`, `consoleData.ts` | **Client-Side Fixture** | Filtering/sorting/density/inspector work locally over 9 static rows. Zero connection to `flightrecorder` or `audit.Logger`. |
| Console: Policy Decisions precedence simulator | `PolicyDecisionsView.tsx` | **Simulated (Client-Side Mirror)** | Mirrors `internal/enforce/engine.go` precedence logic in TypeScript booleans. Does **not** evaluate real YAML policies, scanners, DLP, or `internal/decision`. |
| Console: Agent Activity & Containment / Kill Switch | `AgentActivityView.tsx`, `consoleData.ts` | **Simulated (Browser State Only)** | Toggles React `useState` for 4 `SIMULATED_SESSIONS`. Real backend endpoints `/api/v1/killswitch` and `/api/v1/containment` exist but are never called. |
| Console: Approvals workflow | *(Missing view)* | **Incomplete / Absent in UI** | Backend supports `/api/v1/approvals` (`admin_api.go:375-406`), but the Console has **no Approvals queue/grant/deny view**. |
| Console: Audit Evidence tamper & F22-06 explorer | `AuditAndRemoteViews.tsx`, `evidence.ts` | **Simulated / Educational** | Toggle swaps 3 hardcoded rows. Real cryptographic verification exists only in Go (`internal/evidence`) and CLI (`watchman evidence verify`). |
| Console: Remote Verification levels & sinks | `AuditAndRemoteViews.tsx` | **Static Documentation Table** | Lists 6 assurance levels and 6 sink types; no live queue depth, sink error, or `VerifyRemote` execution. |
| Console: Configuration Presets viewer | `ConfigAndSystemViews.tsx`, `consoleData.ts` | **Static Excerpt Viewer** | Shows truncated core excerpts of `configs/*.yaml` (not full files, no editor, no live config fetch, no validation, no hot reload). |
| Console: System Status & 27-path registry | `ConfigAndSystemViews.tsx`, `networkPaths.ts` | **Static Metadata** | Accurate pre-release status, toolchain (`1.26.12`), platform table, and 27-path filter; no live daemon metrics, uptime, or `ProbeCapabilities()` call. |
| Network Proxy, MCP Mediation, Scanner, KillSwitch, Containment, Approvals, FlightRecorder, Remote Evidence | `internal/*`, `cmd/watchman` | **Functional (CLI / Local Server)** | Genuine Go implementations tested locally and in CI (unit, race, fuzz, e2e). |
| Hot Policy Reload | `proxy.go:209`, `engine.go:295`, `inspect.go:108` | **Implemented Library / Unwired** | Methods exist and are unit-tested, but zero CLI, signal (`SIGHUP`), watcher, or HTTP API trigger calls them. |
| Session Profiling & Adaptive Escalation timers | `config/schema.go:567-584`, `session.go:420` | **Schema Only / Partially Unwired** | `DomainBurst`, `WindowMinutes`, `AnomalyAction`, `SessionTTLMinutes`, `CleanupIntervalSeconds`, `LevelDurationSeconds`, `DeescalationCheckSeconds`, `CooperativeToolDownweight` are validated/defaulted but not consumed by runtime. |
| OpenTelemetry (`emit.otlp`) | `config/validate_telemetry.go` | **Not Implemented** | Explicitly rejected during config validation. |

---

## 7. Security Gap Analysis

### 7.1 Strong Existing Protections (Do Not Weaken)

- **Immutable safety floor** across SSRF metadata, DNS rebinding (IP-pinned `DialScanSnapshot` + `net.Dialer.Control`), malformed framing (`internal/protocol`, `internal/jsonscan`), core DLP, core prompt-injection rules (F9.3-01 fixed), and approval replay/expiry/mismatch.
- **Monotonic 6-rank enforcement precedence** (`internal/enforce/engine.go:420-615`) where `KILL_SWITCH` and `CONTAIN` supersede even `fail_closed` evidence pauses and approvals.
- **Single-use SHA-256-bound approvals** (`internal/approval/approval.go`) with automatic invalidation on policy-hash change.
- **Strict evidence integrity:** Schema v2 Ed25519 receipts, hash-chained segments, lifetime OS file lock (`recorder.lock`), F22-06 correction receipts for `fail_closed` remote failures, symlink-safe reads (`internal/securefile`).
- **Hardened MCP HTTP listener** (`internal/mcp/proxy_http.go`): mandatory bearer token on non-loopback binds, `Host` allowlist, `Origin` check, SHA-256 constant-time token compare, `limitListener`.
- **Hardened container & Kubernetes baselines:** Digest-pinned `Dockerfile` (`distroless/static:nonroot` uid `65532`), `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, `automountServiceAccountToken: false`, `RuntimeDefault` seccomp, default-deny `NetworkPolicy`, `ClusterIP` only (8081/9090 unexposed).
- **Automated drift & security CI:** `make security-assurance`, 32 fuzz targets in CI `fuzz-smoke`, `govulncheck`, `gitleaks`, `staticcheck`, `actionlint`, `kubeconform -strict`, `check-security-drift.sh`, `check-deployment-security.sh`.

### 7.2 Open Architectural & Code-Level Security Gaps

| Severity | ID | Category | Finding & Source Reference | Impact |
|---|---|---|---|---|
| **High** | **R-01** | Network Bypass / Privilege | Default `sandbox.network_mode: inherit` lets supervised MCP stdio and `watchman exec` children open raw TCP/UDP/DNS sockets bypassing all inspection (`internal/egress/registry.go:1015-1053`, `docs/known-limitations.md`). Opt-in `deny` blocks all sockets including loopback proxy (making proxy-using agents unusable in `deny` mode). Linux `CLONE_NEWNET` requires `CAP_SYS_ADMIN`/root. Owner sign-off blank. | Complete egress bypass for untrusted child code unless paired with external container/firewall/netns controls. |
| **High** | **R-02** | Opaque HTTPS | Default `tls_interception.enabled: false` leaves CONNECT payloads uninspected (`internal/proxy/forward.go:90-115`). Properly labeled `opaque_connect` / `payload_inspection=unavailable`, but owner sign-off blank. | DLP and prompt-injection controls do not inspect encrypted HTTPS traffic unless TLS MITM or external TLS gateway is enabled. |
| **High** | **SEC-01** | Auth / AuthZ / Non-Repudiation | `AdminHandler` (`internal/enforce/admin_api.go:99-145`) relies on a **single shared static bearer token** (`kill_switch.api_token`) with no user accounts, RBAC/scopes, token expiry, rotation, or MFA. `actor` and `approver` fields in POST bodies (`admin_api.go:191,297,355,404`) are **caller-supplied** strings. | Any token holder has full kill-switch/containment/approval power and can spoof audit attribution. Unsuitable for team/org products. |
| **High** | **SEC-02** | API Exposure / Transport | All 4 listeners (`srv`, `mcpSrv`, `adminSrv`, `metrics`) serve **plain HTTP** (`internal/cli/runtime/run.go:296-313`, `internal/telemetry/telemetry.go:192`). `AdminHandler` has no `Host` allowlist, no `Origin` check, and no CORS policy. | Exposing `adminSrv` off loopback sends bearer tokens in cleartext; connecting a browser console directly risks DNS rebinding, CSRF, or token theft in `localStorage`. |
| **Medium** | **SEC-03** | Resource Exhaustion (DoS) | `adminLn` (`internal/cli/runtime/run.go:264`) and the telemetry `/metrics` listener (`internal/telemetry/telemetry.go:180`) are **not** wrapped in `newLimitListener` (unlike `ln` line 193 and `mcpLn` line 251). | Unbounded TCP connections can exhaust file descriptors / goroutines on the admin or metrics listener. |
| **Medium** | **SEC-04** | Rate-Limit Bypass | `AdminHandler.pruneAuthBucketsLocked` (`internal/enforce/admin_api.go:467-478`) calls `clear(h.failures)` when tracked client IPs exceed `1024`. | An attacker rotating source IPs (or behind an L4/shared proxy) can flush all brute-force failure counters globally. |
| **Medium** | **SEC-05** | Side-Channel / Consistency | `telemetry.go:217` compares the metrics bearer token using `subtle.ConstantTimeCompare([]byte(got), []byte(want))` directly instead of SHA-256 digests (unlike `admin_api.go:136-138` and `mcp/proxy_http.go:399-403`). | Leaks bearer token byte-length timing information. |
| **Medium** | **SEC-06** | Audit & Control Usability Bug | `AdminHandler.handleContainmentList` (`admin_api.go:281-285`) truncates session targets (`[:8] + "..."`), while `handleContainmentRelease` (`admin_api.go:365`) requires the **full** target ID. Same truncation occurs in `KillSwitch.Status()` (`killswitch.go:608`). | Prevents a UI or CLI from releasing a contained/killed session discovered via list endpoints, encouraging unsafe token exposure workarounds. Needs non-secret opaque handle/ref IDs. |
| **Medium** | **SEC-07** | Client / Unauthenticated Proxy | `fetch_proxy` and `forward_proxy` listeners have zero client authentication (`internal/config/validate.go:820-832` warns on non-loopback binds). | Any host able to reach port `8888` can consume egress quota, trigger approvals, or inject spoofed `X-Watchman-Agent` / `X-Watchman-Session-Token` headers. |
| **Medium** | **SEC-08** | Multi-Tenancy Isolation | No `tenant_id` / `org_id` / `workspace_id` exists in `config.Config`, `session.State`, `receipt.Receipt`, `approval.Binding`, `flightrecorder`, or `AdminHandler`. | Single-tenant only. Adding cloud/SaaS multi-tenancy without tenant-scoped auth, keys, evidence chains, session stores, and quotas would risk severe cross-tenant data leakage. |
| **Medium** | **SEC-09** | Platform Isolation Gaps (F22-05 / T-14) | Windows Job Object assignment race, ineffective `os.Interrupt` graceful stop, and untested native Windows ACL/symlink/lock paths (T-14); Linux applies no Landlock/seccomp/userns; `js/wasm` lacks subprocess/file modes. | Documented in `docs/known-limitations.md` and `docs/phase22-final-engineering-acceptance.md`. |
| **Medium** | **SEC-10** | Release & Supply Chain | No release tag; `release.yml` never executed; GitHub private vulnerability reporting & `main` branch protection recorded as unconfigured in Stage 22; no independent third-party audit. | Cannot ship verified signed binaries or make enterprise assurance claims yet. |
| **Low** | **SEC-11** | Logic Bug (Exposure Report) | `internal/cli/telemetry/telemetry.go:155-166` `isLoopbackListen` splits on the first `:`—falsely marking `":9090"` (wildcard bind!) as `loopback_only=true` and `"[::1]:9090"` as `loopback_only=false`. | Misleads operators auditing telemetry exposure. |
| **Low** | **SEC-12** | Audit Integrity & Local Key Trust | Local attacker possessing the Ed25519 signing key can rewrite the local hash chain unless independent remote sinks + signed checkpoints exist. Receiver-side WORM/immutability is never verified by Watchman. | Properly documented, but product UX must preserve honest 6-level assurance distinctions. |
| **Low** | **SEC-13** | Unreaped Session Memory | `session.Store.StartReaper()` is never started in `enforce.New` or `run.go`. Memory remains bounded (`MaxSessions`), but expired sessions linger until `GetOrCreate`/`ListIDs`/`Count` runs, potentially causing spurious `ErrCapacity` denials or stale `watchman_active_sessions` gauge values. | Minor availability & metric-accuracy risk. |
| **Low** | **SEC-14** | Concurrency & Streaming Windows | Hot-reload during active streams, cross-event rolling window fixed at 512 bytes, partial-forwarded bytes cannot be retracted, telemetry queue is in-memory only, `reloadStateLocked` scans full segment history under mutex when disk size changes. | Documented limits; `flightrecorder` lock contention worsens under large logs (>10s of MB). |

---

## 8. Product Readiness Assessment

Separating **Essential for Standalone Developer Product (v1.0 Local/Self-Hosted)** from **Future Enhancements (Team / Cloud / Enterprise)**.

| Product Dimension | Current State | Essential for Standalone Product (v1.0) | Future Enhancement (v2+ Team/Cloud) |
|---|---|---|---|
| **Installation & onboarding** | Source build (`go build`), Docker, Compose, K8s; no release tags/binaries/install script. | Signed prebuilt binaries (Homebrew/tarball/SHA256), `watchman init` wizard (preset + keys + admin token + local console setup), first-run doctor check. | Desktop menu-bar app, IDE setup extensions, guided cloud deploy templates. |
| **Persistent runtime** | Foreground `watchman run`; separate `mcp proxy`/`exec` fight over `recorder.lock`. | Managed daemon mode (`watchman daemon start/stop/status`, launchd/systemd units), single writer coordinator accepting MCP/exec event submissions over local Unix socket or IPC. | HA multi-replica deployment with external durable DB + distributed lock/broker. |
| **Management API** | 7 admin routes, single token, no TLS/CORS/read APIs. | Versioned REST `/api/v1` + OpenAPI spec covering status, health, events, sessions, agents, approvals, containment, kill switch, evidence, config, dry-run; Unix socket + loopback TLS/proxy support. | gRPC control plane, fleet registration API, multi-node federation. |
| **Live security event streaming** | Write-only JSON audit log + Prometheus `/metrics`. | Authenticated SSE endpoint (`/api/v1/events/stream`) with ring buffer, `Last-Event-ID` resume, backpressure drops surfaced honestly, redacted payloads. | Kafka/NATS fan-out, persistent alerting webhooks with DLQ, PagerDuty/Slack routing. |
| **Policy management** | Static YAML files + CLI `check`/`rules`; unwired `UpdateConfig`. | Read active redacted policy, list/diff presets, strict validate endpoint, atomic hot reload (`POST /api/v1/policy/reload` + `SIGHUP`), versioned rollback snapshots, rule-bundle UI. | Visual policy builder, GitOps sync, PR policy checks, staged rollouts/canarying. |
| **Dry-run evaluation** | CLI `watchman check --url`, `explain`, `mcp scan`. | `POST /api/v1/simulate` running the **real** Go scanner/policy/MCP inspector (no side effects, no evidence append) so Console simulator uses real engine verdicts. | Batch corpus regression runner, shadow-mode diff reports against live traffic. |
| **Event replay** | Offline `evidence inspect` / `export` only. | Re-evaluate historical sanitized receipts/JSONL fixtures against candidate policy YAML (`watchman replay` + API) to quantify ALLOW→BLOCK diffs before reload. | Full forensic timeline reconstruction across distributed agents. |
| **Multi-call behavioural detection** | `internal/mcp/chains` (in-memory, 6 built-in patterns + salted taint); `SessionProfiling` unwired. | Wire `SessionProfiling` (`DomainBurst`, `WindowMinutes`, `TTL`, reaper) & expose chain/taint alerts in event stream & session inspector. | Cross-session/cross-agent anomaly detection, ML/statistical baselining. |
| **Audit investigation** | Linear CLI `evidence inspect`/`export` (64 MiB cap). | Incremental SQLite (pure-Go or WAL) read-only **projection index** fed by `flightrecorder` appends; filter by time/verdict/agent/session/transport/reason, cursor pagination, receipt detail & verify-on-demand. | External OLAP/ClickHouse/Postgres backend, compliance report packs (SOC2/EU AI Act). |
| **Agent inventory** | Header `X-Watchman-Agent` & ephemeral `session.State`; no registry. | Live `/api/v1/agents` & `/api/v1/sessions` view derived from `session.Store`, `ConnRegistry`, containment, kill switch, and projection index, with **opaque non-secret `session_ref`** handles. | Cryptographic agent identity (SPIFFE/mTLS), ownership tags, posture scoring. |
| **Authentication** | Single static bearer token; caller-supplied `actor`/`approver`. | Local OS-trusted Unix socket or bootstrap session cookie (`HttpOnly`, `SameSite=Strict`, CSRF token) + hashed API tokens with scopes & verified server-side actor identity. | OIDC/SSO (SAML), SCIM, MFA, per-user RBAC (`viewer`/`operator`/`admin`), passkeys. |
| **Organization management** | None (single-tenant only). | Explicit single-workspace model with clean `workspace_id` extension column reserved (no speculative bloat). | Multi-tenant orgs, teams, namespaces, per-tenant keys/quotas/billing/isolation. |
| **Deployment options** | Dockerfile, Compose, single-replica K8s, macOS/Linux/Win cross-builds. | Embedded Console SPA served from optional control-plane listener (single-binary developer UX), polished Compose + Helm/Kustomize + systemd/launchd recipes, live Windows T-14 & Linux `CLONE_NEWNET` validation. | Managed SaaS control plane, BYOC Terraform modules, eBPF/transparent proxy sidecar. |
| **Developer integrations** | `examples/demo`, `examples/browserless`, `examples/local-mcp`, `claude-code.yaml`, `cursor.yaml`. | Verified copy-paste wrappers (`watchman wrap -- claude`, `HTTP_PROXY`/`HTTPS_PROXY` env helper, CA trust installer), MCP config generator, lightweight TS/Python SDK wrappers? (optional post-v1). | Native IDE extensions, LangChain/CrewAI/AutoGen/OpenAI Agents SDK plugins, OpenTelemetry (OTLP) exporter. |
| **Documentation** | Very thorough security/ops docs (79+ MD files); some stale stage refs. | Product-oriented docs: 5-min quickstart with Console, daemon & API reference (OpenAPI), single source of truth removing stale README/limitation contradictions. | Interactive playground hosted on docs site, threat-response playbooks, compliance guides. |

**Overall Product Readiness Verdict:** **3 / 10 for standalone developer product**, **8 / 10 for security-engine core maturity**. The gap is overwhelmingly in the thin control-plane, local persistence/index, and frontend integration layers—not the engine.

---

## 9. Technical Debt Assessment

1. **Unwired validated config fields (high confusion debt):**
   - `SessionProfiling.DomainBurst`, `WindowMinutes`, `AnomalyAction`, `SessionTTLMinutes`, `CleanupIntervalSeconds` (`internal/config/schema.go:575-584`) are defaulted (`defaults.go`) and validated (`validate.go:645-651`), yet **only `MaxSessions` is read** (`proxy.go:151`, `enforce/engine.go:214`).
   - `AdaptiveEnforcement.LevelDurationSeconds`, `DeescalationCheckSeconds`, `CooperativeToolDownweight` (`schema.go:568-573`) are defaulted/validated, yet **only `Enabled` is read** (`containment.go:397`).
   - `session.Store.StartReaper()` (`session.go:420`) is never called anywhere in production.
2. **Unwired hot-reload path:** `Proxy.UpdateConfig` (`proxy.go:209`), `Engine.UpdateConfigWithActor` (`engine.go:295`), and `Inspector.UpdateConfig` (`mcp/inspect.go:108`) are implemented and tested, with **zero runtime caller** (no SIGHUP, no file watcher, no API route). Also note `Proxy.UpdateConfig` takes an optional `*scanner.Scanner`, so reloading DLP/SSRF/allowlist patterns cleanly requires constructing and validating a fresh `*scanner.Scanner` before swapping.
3. **Single-writer lock limits multi-process ergonomics:** `flightrecorder.Open` holds a lifetime OS file lock (`recorder.lock`), which is great for integrity, but running `watchman run` + `watchman mcp proxy` + `watchman exec` on the same machine forces separate evidence dirs or lock failure (`ErrWriterActive`).
4. **Full-segment linear reload/verify:** `flightrecorder.reloadStateLocked()` (`recorder.go:336-419`) and `evidence.VerifyPath` (`verify.go:424`) read whole segments into memory (64 MiB limit). Unsuitable for interactive UI filtering/pagination.
5. **Admin API listener hardening parity gap:** `admin_api.go` lacks the `Host`/`Origin` protections present in `mcp/proxy_http.go` and lacks the `newLimitListener` wrapper present on `srv` and `mcpSrv` in `run.go`. `telemetry.go:217` lacks SHA-256 hashing before constant-time compare. `cli/telemetry/telemetry.go:155` has the IPv6/wildcard `isLoopbackListen` bug.
6. **Test gap:** `internal/cli/telemetry` has **0 test files**. `website/` has **0 unit/component/e2e tests** and **0 CI workflow jobs**. Windows runtime (**T-14**) remains untested.
7. **Frontend dependency & hygiene debt:**
   - **6 unused font packages** in `website/package.json` (`@fontsource-variable/dm-sans`, `geist`, `geist-mono`, `space-grotesk`, `@fontsource/ibm-plex-mono`, `@fontsource/ibm-plex-sans`)—only `inter-tight`, `inter`, and `jetbrains-mono` are imported in `website/src/main.tsx:12-14`.
   - Version comment drift across `App.tsx` (`v7.0`), `main.tsx` (`v7.2`), `tokens.css` (`v6.0` & `v7.2`), and commit `74570bb` (`v7.6`).
   - Hardcoded percentage/counts (`66.7%`, `18 of 27 paths`) and inline RGBA spotlight strings in `ConsoleOverview.tsx:31-75,455-456` instead of computing from `ALL_REGISTERED_PATHS` and CSS tokens.
   - Hash routing in `App.tsx` omits `consoleEventId` from the URL hash.
   - Heavy marketing WebGL dependencies (`three`, `ogl`, `lottie-web`, `gsap`, `lenis`) coexist in the same app package as the operator console (mitigated by `lazy()` + `manualChunks`, though worth splitting into distinct builds or routes when the product console grows).
8. **Historical documentation drift:** Earlier reports (`docs/launch-readiness-audit.md`, `docs/security/phase-9.4-security-closure.md`, `docs/phase22-final-engineering-acceptance.md`) still mention dirty working trees, tag-pinned Dockerfiles, or `gobwas/ws@v1.5.0`, whereas current `HEAD` (`74570bb`) is clean, digest-pinned, and on `gobwas/ws v1.6.0`. A single living status file would eliminate confusion.
9. **Structured receipt metadata:** Streaming/cancellation/inspection-scope markers (`partial_forwarded`, `stream_cancelled`, `inspection_scope`, `payload_inspection`) are still serialized as text suffixes in `Receipt.Reason` (`enforce/engine.go:880-915`) rather than typed `EvidenceMetadata` fields.

---

## 10. Proposed Target Architecture

**Guiding Principle:** Preserve 100% of Watchman's existing Go detection, normalization, transport, enforcement, and cryptographic evidence packages. Add a thin, auditable, fail-closed **Control Plane + Projection Layer** around `enforce.Engine` and `proxy.Proxy`, keeping the immutable `flightrecorder` as the single source of cryptographic truth.

```mermaid
flowchart TB
    subgraph Clients["Clients & Developer Tools"]
        AgentHTTP["HTTP / Forward / WS Agents"]
        AgentMCP["MCP Clients (stdio / HTTP / WS)"]
        AgentExec["watchman exec / wrap"]
        CLI["watchman CLI"]
        UI["Watchman Console (Embedded SPA or Dev Vite)"]
    end

    subgraph Daemon["Single Watchman Daemon Process (watchman run / daemon)"]
        subgraph ExistingEngine["EXISTING SECURITY ENGINE (Unchanged Core)"]
            Proxy["proxy.Proxy (Fetch / Forward / CONNECT / MITM / WS)"]
            MCP["mcp.HTTPHandler & Inspector"]
            Scanner["scanner.Scanner + reqpolicy + protocol + shield"]
            Enforce["enforce.Engine (KillSwitch, Containment, Approvals, Sessions, Telemetry)"]
            FR["flightrecorder (Immutable Hash Chain, Single Writer, Ed25519)"]
            RemoteFwd["evidence/remote.Forwarder + Queue"]
            Proxy --> Scanner --> Enforce
            MCP --> Scanner --> Enforce
            Enforce --> FR --> RemoteFwd
        end

        subgraph NewControlPlane["NEW THIN CONTROL PLANE (Additive Packages)"]
            IPC["Local Unix Socket Ingest (Optional: MCP stdio / exec event forwarder)"]
            Projector["Event Projector (internal/eventstore — SQLite WAL or Append Index)"]
            Hub["Live Event Hub (internal/eventhub — Bounded Ring + SSE Fan-out)"]
            API["Control Plane API v1 (internal/controlapi — AuthN, RBAC/Scopes, CSRF, Host/Origin, limitListener)"]
            Sim["Dry-Run & Replay Service (Reuses scanner.Scanner + enforce + evidence)"]
            Reloader["Policy Lifecycle Manager (Validate -> Build Scanner -> Atomic Swap -> Audit)"]
            Assets["Optional Embedded Console Assets (go:embed, opt-in flag)"]
        end

        Enforce -->|"Post-decision non-blocking emit (with drop metric)"| Hub
        FR -->|"Sequential tail / cursor checkpoint"| Projector
        IPC -->|"Authenticated local ingest"| FR
        API --> Enforce
        API --> Projector
        API --> Hub
        API --> Sim
        API --> Reloader
        API --> Assets
    end

    subgraph External["External Storage / Observability"]
        Sinks["Remote Evidence Sinks (HTTPS / S3 / Webhook)"]
        SIEM["SIEM Exporters (Webhook / Syslog / Splunk / Elastic / future OTLP)"]
        Prom["Prometheus (/metrics)"]
    end

    AgentHTTP --> Proxy
    AgentMCP --> MCP
    AgentExec -.->|"Local socket (optional)"| IPC
    CLI -->|"Unix socket / Bearer / Loopback TLS"| API
    UI -->|"Same-origin /api/v1 + SSE (Session Cookie + CSRF, or Vite Proxy)"| API
    RemoteFwd --> Sinks
    Enforce --> SIEM
    Enforce --> Prom
```

### Minimum Backend Changes Needed (No Engine Rewrite)

1. **Harden existing `AdminHandler` listener & reuse it as Control Plane v1:** Wrap `adminLn` in `newLimitListener`, add `Host`/`Origin` checks (parity with `mcp/proxy_http.go`), add SHA-256 compare in `telemetry.go:217`, fix `isLoopbackListen`, fix auth bucket eviction (LRU/per-IP bounded eviction instead of `clear()`), and add optional TLS (`--admin-tls-cert`/`--admin-tls-key`) or Unix domain socket listener (`--admin-socket`, `0600`).
2. **Add opaque non-secret `session_ref` / handle IDs:** Map a safe opaque UUID/short-hash (`session_ref`) inside `session.State`, `containment.Record`, `killswitch.ScopedKill`, and `approval.Record` so the UI/CLI can correlate and release contained/killed sessions **without** ever exposing raw session bearer tokens.
3. **Add `internal/eventstore` (read-only projection index):** Derive a disposable, rebuildable SQLite index (or compact mmap/WAL index—evaluate pure-Go `modernc.org/sqlite` vs zero-dep file index in Phase 02) from `flightrecorder` entries with columns for `(seq, timestamp, verdict, outcome, transport, layer, reason_code, agent_id, session_ref, tool_name, target, receipt_id, entry_hash, sig_status)`. If deleted or corrupted, rebuild cleanly from `flightrecorder`—**never** treat the index as security truth!
4. **Add `internal/eventhub` (bounded SSE broadcaster):** Hook `enforce.Engine.RecordDecision` (after durable local persistence succeeds) to fan out redacted JSON summaries to connected SSE subscribers with a fixed ring buffer for `Last-Event-ID` catch-up and explicit `dropped_events` notifications (never blocking the hot enforcement path!).
5. **Add `internal/controlapi` (OpenAPI-specified REST + SSE):**
   - `GET /api/v1/system/status` (version, uptime, policy hash, mode, active listeners, storage status, `process.ProbeCapabilities()`, egress registry summary, queue stats, drop counters).
   - `GET /api/v1/events` (filtered/cursor-paginated query over `eventstore`), `GET /api/v1/events/{id}`, `GET /api/v1/events/stream` (SSE).
   - `GET /api/v1/agents`, `GET /api/v1/sessions`, `GET /api/v1/sessions/{ref}` (active + recent summary, threat score, escalation, containment/kill state, bound tool count).
   - Existing `/api/v1/killswitch*`, `/api/v1/containment*`, `/api/v1/approvals*` upgraded to accept `session_ref` and authenticated server-derived `actor`.
   - `GET /api/v1/evidence/status`, `POST /api/v1/evidence/verify`, `POST /api/v1/evidence/verify-remote`, `GET /api/v1/evidence/export` (streaming JSON/JSONL).
   - `GET /api/v1/policy` (redacted active YAML/JSON + hash), `GET /api/v1/policy/presets`, `POST /api/v1/policy/validate`, `POST /api/v1/policy/reload` (rebuilds `scanner.Scanner`, calls `Proxy.UpdateConfig` / `Engine.UpdateConfigWithActor` / `Inspector.UpdateConfig` atomically), `GET /api/v1/policy/history`.
   - `POST /api/v1/simulate` (stateless dry-run URL/payload/request/MCP tool evaluation through the live engine without appending evidence or mutating session state).
6. **Wire existing latent engine capabilities:** Start `session.Store.StartReaper(ctx, interval)` using `cfg.SessionProfiling.SessionTTLMinutes` & `CleanupIntervalSeconds`; add `SIGHUP` handler triggering the same validated atomic reload manager; either wire `SessionProfiling.DomainBurst`/`WindowMinutes`/`AnomalyAction` + `AdaptiveEnforcement` timers or remove/deprecate dead fields cleanly behind validation notices.
7. **AuthN/AuthZ boundary for browser Console:** Support local single-user mode via loopback + short-lived session cookie exchanged from a one-time bootstrap token printed at startup (or OS-authenticated Unix socket helper), `SameSite=Strict`, `HttpOnly`, `CSRF` double-submit/header token, and explicit opt-in bearer tokens with hashed storage + server-verified principal identity (scopes: `read`, `operate`, `policy_admin`, `super_admin`). **Never** put long-lived admin bearer tokens in browser `localStorage`.

### Recommended Frontend Integration Strategy

- **Keep marketing site and product console cleanly separated** (separate Vite entrypoints or conditional build flag, sharing design tokens/primitives, so the operator console served from the Watchman binary doesn't bundle Three.js/OGL/Lottie/marketing imagery!).
- **Add a typed `src/api/client.ts` + OpenAPI-generated types** with dual-mode runtime provider: `Live Daemon Mode` (same-origin `/api/v1`, SSE reconnect with `Last-Event-ID`) vs `Fixture / Demo Mode` (existing static fixtures for the public website preview, clearly labeled).
- **Add missing `Approvals` view** (pending queue, SHA-256 binding diff, TTL countdown, Grant/Deny with audited operator identity) and wire `AgentActivityView` to real `sessions`/`agents`/`containment`/`killswitch` APIs.
- **Upgrade `PolicyDecisionsView`** to call real `POST /api/v1/simulate` + `POST /api/v1/policy/validate` + `reload` (keeping client-side ladder preview when in Demo Mode).
- **Add CI pipeline** for `website/` (`typecheck`, `oxlint`, `vitest`, `vite build`, Playwright smoke).

---

## 11. Prioritized Implementation Roadmap

Do **not** begin Phase 01 until this audit is reviewed and architectural decisions in §12 / final response are approved.

| Phase | Goal | Core Scope | Category |
|---|---|---|---|
| **Phase 01** | **Security Hardening & Quick Hygiene** | Fix `adminLn`/metrics `limitListener`, `telemetry.go:217` SHA-256 compare, `isLoopbackListen` bug, `pruneAuthBucketsLocked` flush bug, opaque `session_ref` for containment/killswitch/approvals, call `session.Store.StartReaper` with configured TTL, add `internal/cli/telemetry` tests, add `website/` CI job, remove 6 unused `@fontsource*` deps, close doc drift & record owner decision on R-01/R-02. | Essential |
| **Phase 02** | **Daemon Runtime & Read-Only Event Projection** | Add `internal/eventstore` (rebuildable read index fed from `flightrecorder`), `internal/eventhub` (bounded SSE broadcaster), optional Unix domain socket control/ingest listener (enabling `watchman mcp proxy` and `watchman exec` to report into one daemon), `SIGHUP` + atomic `PolicyReloader` (with `scanner.Scanner` rebuild). | Essential |
| **Phase 03** | **Control Plane API v1 & Operator Auth** | Add `internal/controlapi` with OpenAPI 3.1 spec, scoped API tokens + cookie/CSRF auth (server-verified `actor`/`approver`), `Host`/`Origin`/TLS support, and all read/control/evidence/policy/simulate endpoints listed in §10. Keep `AdminHandler` endpoints backward compatible. | Essential |
| **Phase 04** | **Frontend Product Console Integration** | Split Console bundle from marketing WebGL assets (or dedicated build target), build typed API client + live/fixture adapter, connect all 8 views + new **Approvals** view, live SSE stream, event URL deep-linking, real policy editor/diff/validate/reload/dry-run, error/disconnect/auth states. | Essential |
| **Phase 05** | **Developer Onboarding, Replay & Behavioural Detection** | Add `watchman init` wizard, `watchman daemon` service helpers (launchd/systemd), `watchman replay` (re-evaluate historical events vs candidate policy), wire `SessionProfiling` (`DomainBurst`/`WindowMinutes`/`AnomalyAction`) & `AdaptiveEnforcement` timers, optional `--serve-console` embedded UI in binary, update quickstart/API docs. | Essential |
| **Phase 06** | **Release Engineering & Cross-Platform Validation** | Freeze clean release commit, verify `release.yml` (cosign + attestations + SBOM reproducibility), execute native Windows runtime tests (**T-14**) and privileged Linux `CLONE_NEWNET` tests, enable GitHub branch protection & private vulnerability reporting, publish first signed prebuilt binaries. | Essential for public launch |
| **Phase 07** | **Team, Multi-Tenant & Enterprise Expansion** | OIDC/SSO + per-user RBAC, multi-tenant org/workspace isolation (scoped DB/keys/quotas), external Postgres/ClickHouse event store, HA multi-replica evidence ingestion, OpenTelemetry (`emit.otlp`), IDE/framework integrations, independent third-party security audit. | Future Enhancement |

---

## 12. Dependencies & Architectural Risks

1. **Event-store dependency choice (Decision Required):** Adding SQLite (e.g., pure-Go `modernc.org/sqlite` to keep `CGO_ENABLED=0` cross-builds intact) introduces a non-trivial external dependency tree—conflicting with Watchman's minimal-dependency ethos—whereas a custom zero-dependency segmented index adds maintenance burden. Must be decided explicitly before Phase 02.
2. **Single-writer flight recorder vs. multi-process agents:** Running `watchman run`, `watchman mcp proxy`, and `watchman exec` concurrently requires either per-agent directories aggregated by the daemon or a single daemon writer receiving framed entries over an authenticated `0600` Unix socket (preferred).
3. **Browser-to-daemon security model:** Serving the Console from the same loopback/TLS origin (`--serve-console`) eliminates CORS complexity and enables `HttpOnly; SameSite=Strict` cookies + CSRF tokens. Supporting a separate origin (`http://localhost:5173` dev or hosted SaaS UI talking to local daemon) requires strict origin allowlisting and careful token-handling UX (browser mixed-content/PNA restrictions!).
4. **R-01 & R-02 owner acceptance:** Product positioning, defaults, and onboarding copy must remain strictly honest unless OS-level transparent egress interception (e.g., Linux nftables/eBPF/container sidecar) or default TLS interception is chosen as a major architectural investment.
5. **Policy hot-reload atomicity & cost:** Rebuilding `scanner.Scanner` (regexes, DLP patterns, entropy configs, rule bundles) must validate completely before swapping pointers; failed reloads must leave old policy intact and emit a `policy_config_rejected` receipt (reusing `Engine.UpdateConfigWithActor`'s existing semantics). Changes to `tls_interception` CA settings or `approvals.state_file` remain restart-required (`proxy.go:228`, `approval.go:228`).
6. **Evidence durability vs. UI throughput:** Live event fan-out (`eventhub`) must never block the proxy hot path or drop `flightrecorder` entries; slow UI clients must be disconnected/lag-notified with explicit `dropped_events` counters.
7. **Bundle / supply-chain bloat:** Bundling the marketing site's Three.js/OGL/Lottie assets inside the Go security binary would needlessly bloat binary size and attack surface. Console-only build + static asset embedding must be strictly separated.
8. **Pre-existing release blockers:** GitHub private vulnerability reporting, branch protection, `T-14` Windows validation, and lack of independent audit remain open regardless of product feature progress.

---

## 13. Testing & Acceptance Criteria for Subsequent Phases

All phases must preserve existing gates: `make security-assurance` (`check-toolchain`, `source-header-check`, `check-deploy`, `check-drift`, `verify-release-test`, `go vet`, `go test -race -count=1 ./...`), `make fuzz-smoke`, `staticcheck`, and `govulncheck` under pinned `go1.26.12`. **No fail-closed behavior or existing test may be weakened or removed.**

| Phase | Mandatory Automated & Manual Acceptance Criteria |
|---|---|
| **Phase 01** | Unit/race tests proving: `adminLn` & `/metrics` enforce connection cap; `/metrics` uses SHA-256 constant-time compare; `isLoopbackListen` handles `:9090` (`false`) and `[::1]:9090` (`true`); auth limiter cannot be flushed globally via >1024 spoofed IPs; `containment/release` succeeds using `session_ref` returned by `GET /api/v1/containment` without exposing raw session tokens; `StartReaper` reaps expired sessions; `internal/cli/telemetry` has tests; CI runs `website/` typecheck + lint + build; owner decision recorded for R-01/R-02. |
| **Phase 02** | Tests proving: `eventstore` rebuilds identically from `flightrecorder` after index deletion; queries/pagination work across 100k+ synthetic entries within bounded memory (<128 MiB RSS); slow/hung SSE client never blocks `proxy.Proxy` or `enforce.Engine` (drop counter increments); `SIGHUP`/reload swaps `scanner` + `proxy` + `engine` + `mcp.Inspector` atomically under `-race` with zero partial state and rejects invalid YAML keeping previous policy active; two processes (`run` + `mcp proxy`) safely log into one daemon via Unix socket without `ErrWriterActive`. |
| **Phase 03** | OpenAPI 3.1 schema validated; fuzz targets added for new `controlapi` request decoders & query parsers; RBAC tests confirm `viewer` cannot mutate policy/killswitch/approvals; `actor`/`approver` always match authenticated principal (caller spoofing ignored); CSRF & Host/Origin checks reject cross-site browser requests; `POST /api/v1/simulate` produces zero receipts and zero session mutations; `fail_closed` invariants verified intact under simulated storage failure. |
| **Phase 04** | Playwright e2e tests against live local daemon: auth login/logout, live SSE event rendering (ALLOW/WARN/BLOCK/REQUIRE_APPROVAL/CONTAIN/KILL_SWITCH), real approval grant/deny flow, contain/release via `session_ref`, kill switch + recovery, policy validate/dry-run/reload/rollback, evidence verify (including tampered segment displaying `INVALID`), and offline/disconnected state clarity. Zero `console.error` or CSP violations; bundle budget verified (no Three.js/OGL/Lottie inside embedded Console build). |
| **Phase 05** | Clean-machine onboarding test: install → `watchman init` → `daemon start` → connect sample MCP agent → observe live events & approve call in Console → run `watchman replay` on captured log against stricter preset. `SessionProfiling` burst detection tests pass under `-race`. Documentation links & OpenAPI examples verified in CI. |
| **Phase 06** | Clean committed tag built via `release.yml` on GitHub Actions; `verify-release.sh --strict` passes with cosign & attestations; reproducible build check passes; live Docker/Compose/kind tests pass on current commit; native Windows CI passes **T-14** (Job Object, ACLs, locks, graceful stop); Linux privileged CI validates `CLONE_NEWNET` denial. |
| **Phase 07** | Cross-tenant isolation red-team tests (auth, event query, policy, keys, quotas, SSE channels); OIDC/SCIM integration tests; load/soak tests matching target SLOs; third-party penetration test & security audit completed before enterprise GA claims. |
