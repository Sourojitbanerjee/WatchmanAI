# Phase 7A–7C Repository Audit and Implementation Plan

**Date:** 2026-12-17
**Initial Git status:** clean working tree at commit `17ce10b` (all earlier Phase 1–6 work is committed).
**Scope:** Stages 7A (advanced content inspection), 7B (response and streaming security) and 7C (MCP security and tool-call intelligence). Independent Apache-2.0 implementation; no Pipelock code is copied.

## 1. Existing implementation and source files

| Area | Existing files | Existing behavior |
|---|---|---|
| DLP patterns and validators | `internal/config/dlp_patterns.go`, `internal/scanner/dlp_text.go`, `internal/scanner/validators.go`, `internal/scanner/env_secrets.go`, `internal/seedprotect` | Built-in and immutable core patterns, Luhn/Mod97/ABA/WIF/DEA/NPI validators, BIP-39 checksum validation, env/file secrets, canaries. |
| Decoding and normalization | `internal/scanner/decode.go`, `internal/normalize/*` | Bounded BFS decoding (Base64/32/16, URL, HTML, Unicode, UTF-16, JSON escapes, quoted-printable, character codes), NFKC/zero-width/tag stripping, bounded candidate and byte budgets. |
| URL and structured request scanning | `internal/scanner/url.go`, `internal/scanner/core.go`, `internal/mcp/jsonrpc`, `internal/proxy/pipeline.go`, `internal/jsonscan` | SSRF/DNS pinning, URL entropy, JSON-RPC field extraction with depth/node limits, headers, forms, multipart, JSON body DLP and entropy. |
| Redaction and decision engine | `internal/redact`, `internal/finding`, `internal/decision`, `internal/enforce`, `internal/approval`, `internal/killswitch` | JSON/string redaction through the scanner, unified `Decision` with `ALLOW/WARN/BLOCK/REQUIRE_APPROVAL/CONTAIN/KILL_SWITCH`, enforcement adapter precedence, evidence hooks. |
| Response inspection | `internal/scanner/prompt_response.go`, `internal/shield`, `internal/responseencoding`, `internal/proxy/pipeline.go`, `internal/proxy/websocket.go`, `internal/mcp/inspect.go` | Buffered HTTP response scanning with multi-view normalization, HTML hidden text extraction, compression limits, WebSocket frame/message scanning, MCP result scanning. |
| Streaming and SSE | `internal/httpstream/stream.go`, `internal/mcp/transport/sse.go`, `internal/mcp/proxy_http.go` | Bounded copy helpers, strict SSE reader, per-event MCP SSE inspection. General HTTP SSE is buffered by `InspectHTTPResponse`. |
| MCP tools and drift | `internal/mcp/tools/tools.go`, `internal/mcp/tracker.go`, `internal/mcp/policy/policy.go`, `internal/mcp/chains/chains.go`, `internal/session` | Tool poisoning regexes, Unicode checks, annotation mismatch, in-memory canonical-hash baseline, argument policy, session binding, category-chain detection. |
| Evidence and telemetry | `internal/flightrecorder`, `internal/evidence`, `internal/telemetry`, `internal/audit` | Signed receipts, hash-chained segments, redacted audit/telemetry, remote evidence. |
| Tests and fuzz | `internal/scanner/*_test.go`, `internal/mcp/**/*_test.go`, `internal/proxy/*_test.go`, `internal/httpstream/stream_test.go` | Table tests, race tests, 14 fuzz targets and benchmarks. |

## 2. Missing capabilities and security weaknesses

1. **Content entropy for structured content:** `internal/proxy/pipeline.go` uses `strings.Fields`, so JSON such as `{"secret":"<token>"}` stays glued to quotes and keys. Entropy is absent from MCP arguments, MCP results and WebSocket frames.
2. **Cryptocurrency public addresses:** no checksum-validated BTC Bech32/Base58Check or EIP-55 address detection.
3. **Cross-fragment secrets:** only split-hex runs are reassembled. A secret split across adjacent JSON strings (`["sk-ant-", "api03-..."]`) is not reassembled. MCP fields are joined one value at a time.
4. **HTTP SSE streaming:** `forwardHTTPRequest` buffers the entire body. Long SSE streams hit `response_scanning.max_scan_bytes` and block, and cross-event splits bypass per-event inspection in MCP SSE because no rolling window exists.
5. **Cross-message WebSocket inspection:** each message is scanned alone; an instruction or secret split across adjacent messages is missed.
6. **Streaming enforcement semantics:** MCP SSE reports a block event but keeps the stream open; there is no explicit partial-forward marker or idle timeout. General HTTP has no streaming path.
7. **MCP schema and persistent baseline:** `mcp_tool_policy.quarantine_dir` exists but does not persist a baseline. External `$ref`, suspicious sensitive parameters and secrets inside tool metadata are not checked explicitly. A restart resets drift state.
8. **Tool-call taint flow:** chain analysis uses tool categories only. A secret returned by tool A and placed in the arguments of network tool B is not correlated.
9. **Resource bounds:** streaming needs explicit window, event, total-byte and idle limits. JSON parsing needs explicit partial-inspection behavior.

## 3. Duplicate functionality to reuse

- Reuse `scanner.ScanTextForDLP`, `ScanResponseWithSuppress`, the existing validators and `normalize` package; do not add regex copies.
- Reuse `decision`, `blockreason`, `evidence` emission paths and `redact` helpers.
- Reuse `atomicfile.Write` for the persistent tool baseline.
- Reuse the existing `httpstream` package for SSE parsing and the rolling window instead of adding a new streaming engine.
- Reuse `mcp/transport.SSEReader` behavior for framing semantics in the new `httpstream` SSE reader.

## 4. Required architectural changes

Keep the existing pipeline stages: normalize → classify → DLP → prompt injection → protocol inspection → policy decision → enforcement → evidence/telemetry.

1. `internal/scanner`: add `content_entropy.go` (tokenized entropy with UUID/digest/prose guards), address validators in `validators.go` and `dlp_patterns.go`, and bounded adjacent-JSON-string reassembly in `dlp_text.go`.
2. `internal/httpstream`: add `sse.go` with `SSEReader` and a bounded `RollingWindow.` The window keeps only the last `window_bytes` of previous content. The detection horizon equals that window and is documented.
3. `internal/config`: add `streaming_inspection` (`enabled`, `action`, `max_event_bytes`, `window_bytes`, `max_events`, `max_total_bytes`, `idle_timeout_seconds`) with strict validation; add `mcp_tool_scanning.persist_baseline`; add `tool_chain_detection.taint_ttl_seconds`. Defaults keep old behavior safe: streaming is enabled for SSE with the configured `response_scanning.action`.
4. `internal/proxy`: stream `text/event-stream` responses event by event with rolling inspection, total/event/idle limits, explicit partial-forward evidence metadata, and cross-message WebSocket rolling checks. Non-SSE responses keep the existing buffered path.
5. `internal/mcp`: rolling cross-event SSE inspection, persistent baseline loading in `NewInspector`, taint recording on tool results and checking on tool arguments, entropy on tool arguments/results.
6. `internal/mcp/tools`: schema checks (`$ref`/`$schema` remote URLs, sensitive parameter names, secrets in definitions), persisted baseline load/save/approve.
7. `internal/mcp/chains`: salted SHA-256 token taint with bounded history, TTL expiration and per-session isolation. Only hashes are stored, never plaintext.
8. CLI: `watchman mcp baseline status|approve` to inspect and explicitly approve a tools/list baseline from a JSON file.

## 5. Proposed files to create or modify

Create: `docs/phase7-abc-audit.md`, `docs/advanced-content-inspection.md`, `docs/response-streaming-security.md`, `docs/mcp-security-intelligence.md`, `internal/scanner/content_entropy.go`, `internal/httpstream/sse.go`, tests and fuzz targets.

Modify: `internal/config/{schema,defaults,validate}.go`, `internal/config/dlp_patterns.go`, `internal/scanner/{core,dlp_text,validators}.go`, `internal/proxy/{pipeline,forward,websocket}.go`, `internal/mcp/{inspect,proxy_http}.go`, `internal/mcp/tools/tools.go`, `internal/mcp/chains/chains.go`, `internal/cli/runtime/mcp.go`, docs and Makefile fuzz list if needed.

## 6. Test strategy

- Unit tests for valid/invalid addresses, BIP-39, entropy false positives, nested encoding and adjacent JSON split secrets, depth/size bounds.
- HTTP forward-proxy SSE tests with ephemeral `httptest` servers: split prompt injection across events, split secret, multi-line `data:`, event size cap, total cap, idle timeout, client cancel, upstream truncation, partial-forward outcome.
- MCP SSE rolling cross-event test.
- WebSocket cross-message split test where practical.
- MCP tool tests: schema `$ref`, sensitive parameter, persistent baseline across restart, explicit approval, malformed schema; taint flow and expiration; entropy in arguments/results.
- Fuzz targets for the SSE parser and rollout window; existing fuzz suite kept.
- Race tests for stream and session state, benchmarks for entropy and scanner.

## 7. Performance and resource considerations

- `window_bytes` bounds memory per stream to O(window) plus one event. `max_event_bytes`, `max_events`, `max_total_bytes` and `idle_timeout_seconds` bound CPU and time.
- Entropy tokenization is linear and capped by input bytes.
- JSON reassembly is bounded to a fixed number of strings and a fixed window size.
- Taint history is bounded by history cap, TTL and a per-session token cap.
- Persistent baseline uses atomic writes and a 4 MiB parse cap.
- No regex uses backtracking; all patterns use RE2 (`regexp`).
