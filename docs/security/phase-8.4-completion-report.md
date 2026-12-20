# Phase 8.4 — Completion Report

**Date:** 2026-12-20
**Baseline:** Phase 8.3 (`0f69e81`)
**Scope:** Protocol Security Hardening & Parser Integrity (Phase 8.4 only)

---

## 1. Deliverables

| Deliverable | Status | Location |
|---|---|---|
| Hardened HTTP framing/header validator | Complete | `internal/protocol/httpguard.go` |
| Hardened WebSocket frame/close validation | Complete | `internal/wsutil/wsutil.go` (used by `internal/proxy/websocket.go`, `internal/mcp/transport/wsclient.go`) |
| Aligned SSE parsers | Complete | `internal/httpstream/sse.go`, `internal/mcp/transport/sse.go` |
| Hardened SNI parser | Complete | `internal/proxy/sni.go` |
| Hardened JSON-RPC/JSON validation | Complete | `internal/jsonscan/jsonscan.go`, `internal/mcp/jsonrpc/jsonrpc.go`, `internal/mcp/tracker.go`, `internal/mcp/proxy_stdio.go` |
| Streaming inspection hardening | Complete | `internal/proxy/sse_stream.go`, `internal/proxy/websocket.go`, `internal/mcp/proxy_http.go` |
| Upstream response validation | Complete | proxy forward/fetch, MCP HTTP handler, MCP HTTP client (`internal/mcp/transport/httpclient.go`) |
| Adversarial + regression tests | Complete | `phase8_4_test.go` in `protocol`, `proxy`, `mcp`, `mcp/transport`, `mcp/jsonrpc`, `httpstream`, `wsutil`, `jsonscan`, `responseencoding` |
| Fuzz targets | Complete | HTTP request/response semantics, SSE readers (httpstream + MCP transport), WebSocket frame header + fragment processing, JSON-RPC validate/parse, JSON duplicate keys, SNI parser, response body decoding |
| Protocol security documentation | Complete | `docs/security/phase-8.4-protocol-hardening.md` |
| Completion report | Complete | This file |

## 2. Key Hardening Changes

1. **HTTP boundary validation (`internal/protocol`)** — `ValidateRequest` /
   `ValidateResponse` now run in proxy `ServeHTTP`, TLS-interception handlers,
   proxy forward/fetch response paths, MCP HTTP listener handlers, and the MCP
   HTTP client. They reject ambiguous framing, duplicate singleton/conflicting
   headers, unsupported/ambiguous upgrades, oversized header blocks (>1 MiB or
   >256 fields), invalid header names, and invalid UTF-8/control characters in
   header values. Forwarding strips hop-by-hop and framing headers and
   recomputes exact lengths.

2. **WebSocket frame integrity** — Shared `ValidateFrameHeader` and
   `ValidateClosePayload` reject reserved opcodes, fragmented/oversized
   control frames, negative/overflow lengths before allocation,
   client/server masking-role violations, invalid close payload length/codes
   (1005/1006 on wire), and invalid close reasons. Both proxy pumps and the MCP
   WebSocket client apply these checks.

3. **SSE parser alignment** — Both SSE parsers strip leading BOM, reject
   invalid UTF-8/NUL/control characters, bound per-event bytes across field
   values, reject truncated events at EOF, and prevent formatting injection
   (CR/LF/NUL).

4. **JSON-RPC parser integrity** — Fail-closed malformed JSON handling in
   `RejectDuplicateKeys`; trailing-token and invalid-UTF-8 rejection in
   `ExtractFields`; `ParseMessages` re-validates duplicate keys/UTF-8;
   `ValidateMessage` rejects non-scalar/oversized IDs; tracker ID
   canonicalization accepts only scalar string/number IDs.

5. **Streaming inspection** — Proxy SSE, MCP SSE relay, and MCP HTTP bridge
   now stop forwarding after BLOCK (no later events or content forwarded).
   Rolling windows remain per-stream and bounded; WARN and partial-forwarding
   metadata behavior is preserved.

6. **TLS SNI parser** — Rejects duplicate SNI extensions, multiple
   `server_name` entries, malformed hostnames, truncated/inconsistent
   lengths, and records beyond the 32 KiB peek window.

7. **Response smuggling** — Proxy forward/fetch and MCP HTTP paths validate
   upstream responses before relaying headers/body, failing closed on
   ambiguous framing or conflicting singleton headers.

## 3. Verification Performed

- `gofmt -l` clean on changed Go files.
- `go vet ./...` passed.
- `go test -count=1 ./...` passed.
- `go test -race -count=1 ./...` passed.
- Relevant fuzz targets executed for a bounded time each (`-fuzztime=2s`):
  - `FuzzValidateRequestSemantics`
  - `FuzzValidateResponseSemantics`
  - `FuzzSSEReader`
  - `FuzzTransportSSEReader`
  - `FuzzFragmentProcess`
  - `FuzzValidateFrameHeader`
  - `FuzzValidateAndParseJSONRPC`
  - `FuzzRejectDuplicateKeys`
  - `FuzzParseClientHelloSNI`
  - `FuzzDecodeRequestBody`
  - `FuzzInspectMCPAndA2A` (existing, re-run)

## 4. Completion Criteria Check

> Malformed or ambiguous traffic cannot cause Watchman to inspect one
> interpretation while forwarding another.

- HTTP framing: malformed/ambiguous headers are rejected before handler
  dispatch, and outbound requests/responses are re-framed from the exact
  inspected bytes with framing headers stripped and recomputed. Go parser
  normalization behavior (CL+TE -> chunked; conflicting CL rejected; duplicate
  identical CL collapsed; Host normalized to request-target authority) was
  verified empirically and documented; no case forwards a different body than
  the one inspected.
- WebSocket: every frame is validated against RFC 6455 rules before payload
  inspection or forwarding; invalid frames close the connection without being
  forwarded.
- SSE: both parsers enforce identical strict text rules and fail closed on
  malformed/truncated/oversized input; BLOCK terminates forwarding.
- MCP/JSON: validation and parsing agree on accepted input; duplicate keys,
  case-folded aliases, trailing tokens, invalid UTF-8, and non-scalar IDs are
  rejected.
- TLS SNI: ambiguous/duplicate/malformed SNI fails closed and mismatches are
  rejected.
- Unsupported transports (HTTP/3/QUIC, h2c, WebSocket over HTTP/2 extended
  CONNECT, encrypted DNS) are documented as unsupported; no protection is
  claimed.

## 5. Residual Risks / Limitations

- Raw HTTP request bytes are parsed by Go's `net/http` server before Watchman
  sees them; normalization behaviors listed above are inherent to that parser.
  Watchman mitigates by failing closed on any ambiguity visible in parsed
  metadata and by re-framing inspected bodies.
- Opaque CONNECT tunnels without TLS interception are destination/SNI checked
  only; payload content is not parsed.
- Streaming detection horizon is limited to `streaming_inspection.window_bytes`.
- SNI verification requires ClientHello in the first TLS record within 32 KiB.
