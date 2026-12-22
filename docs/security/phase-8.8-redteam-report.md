# WatchmanAI Phase 8.8 — Red-Team Adversarial Validation Report

> **Scope note:** This is a project-authored internal red-team report, not an external independent audit or certification. It records the Phase 8.8 assessment; some limitation notes may be superseded by later work. See [Known Limitations](../known-limitations.md) and [Security Review Readiness Package](../security-review/README.md) for current status.

## 1. Executive Summary

A project-internal adversarial assessment was conducted across all nine attack surfaces (A–I) covering network egress enforcement, prompt-injection detection, secret detection & DLP, protocol security, session isolation, resource exhaustion, policy & control-plane integrity, evidence integrity, and deployment/platform security.

- **Confirmed bypasses / weaknesses identified and fixed**: 2
  1. **RTM-001 (Medium)**: `BrowserShield` `ShieldOversizeScanHead` silently discarded sanitized HTML output when response body length exceeded `browser_shield.max_shield_bytes`, allowing tracking pixels and hidden traps in the head to reach clients unsanitized (`internal/proxy/pipeline.go`).
  2. **RTM-002 (Medium)**: `handleConnect` and `relayWebSocket` called unbounded `ConnRegistry.Register` instead of `RegisterBounded`, allowing a single session to bypass `max_per_session_connections` and exhaust global tunnel/WebSocket slots (`internal/proxy/forward.go`, `internal/proxy/websocket.go`).
- **Unresolved architectural / platform boundaries (documented)**:
  1. Non-MITM `CONNECT` tunnels (`tls_interception.enabled: false`) authorize destination/SNI and enforce `SafeDialContext`, but inner encrypted HTTP payloads are opaque by design.
  2. WebSocket message inspection is per-message (unlike SSE `RollingWindow`), so secrets or instructions split across separate WebSocket messages are not reassembled across message boundaries.
  3. Windows lacks POSIX file-mode permission enforcement (`secperm.Enforced = false`), and `js/wasm` does not support OS subprocess containment (`process.ErrUnsupported`).

---

## 2. Testing Metrics

| Metric | Actual result |
|---|---|
| Attack surfaces assessed | 9 (A–I) |
| Attack scenarios attempted | 15 |
| Successful security bypasses | 2 (RTM-001, RTM-002 — both fixed and retested) |
| Critical findings | 0 |
| High findings | 0 |
| Medium findings | 2 (RTM-001, RTM-002) |
| Low findings | 0 |
| Findings fixed | 2 |
| Findings unresolved | 0 (3 documented architectural/platform boundaries) |
| Regression tests added | 8 (`TestRedTeamAttackSurfaceA_*` through `TestRedTeamAttackSurfaceH_*`, `TestRedTeamAttackSurfaceF_PerSessionTunnelConnLimit`) |
| Tests passed | All 62 Go packages (`go test -race -count=1 ./...`) |
| Tests failed | 0 |

---

## 3. Confirmed Findings & Remediation Records

### Finding RTM-001
| Field | Details |
|---|---|
| Finding ID | RTM-001 |
| Severity | Medium |
| Attack surface | B — Prompt Injection & HTML Sanitization (`BrowserShield`) |
| Location | `internal/proxy/pipeline.go:323-344` |
| Root cause | When `OversizeAction == ShieldOversizeScanHead` and `len(currentBody) > MaxShieldBytes`, `pipeline.go` sliced `shieldBody` to `MaxShieldBytes`, ran `shieldEngine.Rewrite`, and then gated applying `sRes.Content` on `int64(len(currentBody)) <= cfg.BrowserShield.MaxShieldBytes` — which was always false for oversized bodies. |
| Preconditions | `browser_shield.enabled: true`, `oversize_action: scan_head` (the default), HTML response `> max_shield_bytes`. |
| Reproduction | `TestRedTeamAttackSurfaceB_BrowserShieldOversizeScanHead` in `internal/proxy/phase8_8_redteam_test.go`: sent an HTML payload `> 128` bytes containing a 1x1 tracking pixel in the head; verified `evil.example/track.png` survived in `outBody` before the fix. |
| Security impact | Tracking pixels, extension-probing scripts, and hidden traps in the inspected head of oversized HTML responses bypassed sanitization. |
| Existing protection | `ShieldOversizeScanHead` was intended to sanitize the first `MaxShieldBytes`; the length check against `currentBody` instead of `shieldBody` negated it. |
| Recommended fix | Splice `sRes.Content` back onto the unsliced tail when `oversized` is true, and emit a `browser_shield` warning when `OversizeAction == ShieldOversizeAllow`. |
| Regression test | `TestRedTeamAttackSurfaceB_BrowserShieldOversizeScanHead` (passes after fix). |

### Finding RTM-002
| Field | Details |
|---|---|
| Finding ID | RTM-002 |
| Severity | Medium |
| Attack surface | F — Resource Exhaustion (Per-Session Connection Isolation) |
| Location | `internal/proxy/forward.go`, `internal/proxy/websocket.go` |
| Root cause | `handleConnect` (`registerTunnelClose`) and `relayWebSocket` called `ConnRegistry.Register` instead of `ConnRegistry.RegisterBounded`. |
| Preconditions | `forward_proxy.enabled: true` or `websocket_proxy.enabled: true`, client supplying `X-Watchman-Session-Token`. |
| Reproduction | `TestRedTeamAttackSurfaceF_PerSessionTunnelConnLimit` in `internal/proxy/phase8_8_redteam_test.go`: a single session could register > 64 active connections without hitting `ErrSessionConnLimitReached`. |
| Security impact | A single malicious session could exhaust global `tunnelSem` (1024) or `wsSem` (128) slots and starve other sessions. |
| Existing protection | `ConnRegistry.RegisterBounded` existed from Phase 8.5 but was not wired into `forward.go` or `websocket.go`. |
| Recommended fix | Use `p.Conns.RegisterBounded` in `registerTunnelCloseBounded` (before `Hijack()`) and `relayWebSocket`, returning `429 Too Many Requests` when a session exceeds its cap. |
| Regression test | `TestRedTeamAttackSurfaceF_PerSessionTunnelConnLimit` (passes after fix). |

---

## 4. Security Coverage Matrix (Final Internal Assessment)

1. **Supported network paths**: HTTP `/fetch`, HTTP forward proxy, `CONNECT` (non-MITM & TLS MITM), WebSocket, SSE, MCP stdio/HTTP/SSE all pass through `protocol.ValidateRequest`/`ValidateResponse`, `Scanner`, `enforce.Engine`, and `SafeDialContext`/`PinnedDialer`.
2. **Malicious instructions**: Direct, hidden HTML, JSON-embedded, and SSE split-event instructions are detected; `ShieldOversizeScanHead` now applies sanitized head content (RTM-001 fixed).
3. **Synthetic secrets**: Header, Base64, and nested JSON synthetic secrets are detected and blocked without echoing plaintext in block responses.
4. **Protocol ambiguity**: `internal/protocol.ValidateRequest` / `ValidateResponse` reject conflicting `Content-Length`, `CL+TE`, unsupported `TE`, and Host/URI authority mismatches.
5. **Session isolation**: Contained sessions (`sess-alpha`) do not block or leak to independent concurrent sessions (`sess-beta`), and per-session connection caps are enforced (RTM-002 fixed).
6. **Resource pressure**: `limitListener`, `httpSem`, `wsSem`, `tunnelSem`, `ConnRegistry` bounds, SSE decompression bounds, and `dnsSem` remain bounded and fail closed.
7. **Policy manipulation**: `enforce: false` cannot downgrade `ssrf_metadata` or immutable findings; unauthenticated Admin API calls return `401`/`503`.
8. **Evidence integrity**: Mid-stream SSE blocks accurately record `partial_forwarded=true` in `EvidenceRecorder`.
9. **Deployment & platform**: Docker/K8s configs default to `fail_policy: fail_closed`, non-root `65532:65532`, read-only rootfs, and validated by `scripts/check-deployment-security.sh`.
