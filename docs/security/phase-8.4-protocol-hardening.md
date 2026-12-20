# Phase 8.4 — Protocol Security Hardening & Parser Integrity

**Status:** Implemented
**Scope:** Watchman-supported HTTP/1.1, HTTP/2 (TLS ALPN), WebSocket (RFC 6455),
Server-Sent Events (SSE), MCP/A2A JSON-RPC (stdio, Streamable HTTP, SSE,
WebSocket), TLS SNI metadata, and bounded content decoding.
**Explicitly out of scope:** HTTP/3/QUIC, cleartext HTTP/2 (h2c), WebSocket over
HTTP/2 extended CONNECT (RFC 8441), opaque CONNECT tunnel payload inspection
(unless TLS interception is enabled), and encrypted DNS transports. Watchman
does not claim protocol protection for these transports.

---

## 1. Parser Audit Summary

The audit covered every parser and framing boundary that can influence an
inspection or forwarding decision:

| Boundary | Implementation | Findings addressed |
|---|---|---|
| HTTP request/response headers and framing | Go `net/http` + `internal/protocol` | Ambiguous CL/TE, duplicate/conflicting singleton headers, Host/absolute-target disagreement, unsupported/ambiguous upgrades, oversized header blocks, control characters/UTF-8 in header values, unbounded header counts |
| Chunked transfer encoding | Go `net/http` + re-framing in proxy/MCP handlers | Watchman reads the decoded body under a bound and re-frames outbound requests from the exact inspected bytes; `Transfer-Encoding` and client `Content-Length` are stripped before forwarding |
| Content-Encoding | `internal/responseencoding` | Stacked codings, mixed identity+compression, duplicate identity, unsupported codings, decompression bounds; body rewrites drop the original `Content-Encoding` |
| WebSocket frames | `internal/wsutil`, `internal/proxy/websocket.go`, `internal/mcp/transport/wsclient.go` | Reserved opcodes, fragmented/large control frames, negative/overflow frame lengths, client/server masking-role violations, invalid close payload length/code/reason, continuation/fragmentation state errors |
| SSE parsing | `internal/httpstream/sse.go`, `internal/mcp/transport/sse.go` | Leading BOM alignment, invalid UTF-8, NUL bytes, control characters in event/id fields, event size counted across field values, CR/line injection in formatting, 1-byte/truncated EOF events |
| MCP JSON-RPC / JSON | `internal/mcp/jsonrpc`, `internal/jsonscan`, `internal/mcp/tracker.go` | Duplicate keys, case-folded schema aliases, trailing tokens, invalid UTF-8, non-scalar/oversized IDs, malformed batch elements, parser disagreement between validation and parsing, `ExtractFields` trailing-token acceptance |
| TLS SNI metadata | `internal/proxy/sni.go` | Duplicate SNI extensions, multiple/ambiguous `server_name` entries, truncated/inconsistent handshake and extension lengths, invalid hostnames, oversized ClientHello records, IP-literal fronting |
| Streaming inspection | `internal/proxy/sse_stream.go`, `websocket.go`, `internal/mcp/proxy_http.go`, `internal/httpstream` | Bounded rolling windows, per-connection window state, fail-closed malformed events, BLOCK stops all further forwarding, WARN preserved, partial-forwarding metadata, MCP SSE relay and HTTP bridge stop the stream after BLOCK |

## 2. Enforced Parser Rules

### 2.1 HTTP framing (`internal/protocol/httpguard.go`)

`protocol.ValidateRequest` and `protocol.ValidateResponse` run at every HTTP
boundary (proxy `ServeHTTP`, TLS-interception handler, forward/fetch response
handling, MCP HTTP listener request/response handling, and the MCP HTTP client).

- Requests: reject `Host` disagreement with absolute-form request targets,
  userinfo in request targets, duplicate singleton headers (`Content-Type`,
  `Content-Encoding`, `Content-Length`, `Transfer-Encoding`, `Host`,
  `Authorization`, `Proxy-Authorization`, `Expect`, `Upgrade`), conflicting
  `Content-Length` vs parsed length, unsupported or stacked
  `Transfer-Encoding` (only a single `chunked` is accepted), and `CONNECT`
  requests carrying a body or `Upgrade`.
- Responses: reject `Content-Length` + `Transfer-Encoding` together, duplicate
  or conflicting `Content-Length`, unsupported/stacked `Transfer-Encoding`,
  duplicate `Content-Type`, `Content-Encoding`, `Location`,
  `Content-Disposition`, `Content-Range`, `WWW-Authenticate`, and body framing
  on no-body statuses.
- Header block bounds: at most 1 MiB total header bytes and 256 header fields;
  only RFC token header names; values must be valid UTF-8 with no CR, LF, NUL,
  DEL, or other control characters except HTAB.
- HTTP/2: connection-specific headers (`Connection`, `Proxy-Connection`,
  `Keep-Alive`, `Transfer-Encoding`, `Upgrade`) are rejected; `TE` may only be
  `trailers`.
- Upgrades: only a single `Upgrade: websocket` with `Connection: upgrade`,
  `Sec-WebSocket-Version: 13`, a single valid 16-byte-base64
  `Sec-WebSocket-Key`, no request body, and method `GET` is accepted. Any other
  `Upgrade` or `Connection: upgrade` without `Upgrade` fails closed.
- Forwarding sanitization: `copyProxyHeaders` and MCP `copySafeUpstreamHeaders`
  strip hop-by-hop headers, `Content-Length`, `Host`, `Expect`, `Trailer`,
  `Upgrade`, and all `Proxy-*` headers, then re-frame the inspected body with a
  computed length. Response header copying strips framing and hop-by-hop
  headers and recomputes `Content-Length`.

### 2.2 Go `net/http` normalization notes

Verified empirically with Go 1.26 on this repository:

- Conflicting duplicate `Content-Length` and unsupported/stacked
  `Transfer-Encoding` are rejected by Go's HTTP parser before handlers run.
- Duplicate identical `Content-Length` values are collapsed to one header by
  Go's server; the single body is read and re-framed exactly.
- `Content-Length` + `Transfer-Encoding: chunked` is accepted by Go's HTTP/1
  server, which discards the `Content-Length` header and decodes the chunked
  body only (`Header.Values("Content-Length")` is empty, `TransferEncoding` is
  `["chunked"]`, `ContentLength == -1`). Watchman inspects the decoded chunked
  body and re-frames the outbound request with an exact computed length, so
  upstream and Watchman interpret the same body. The semantic validator still
  rejects any request/response where both metadata are visible (HTTP/2,
  direct handler calls, or future parser changes).
- Host header is normalized by Go for absolute-form request targets; Watchman
  always dials and forwards to the request-target authority and sets that
  authority as upstream `Host`.

### 2.3 WebSocket (`internal/wsutil`)

`ValidateFrameHeader` and `ValidateClosePayload` are applied in both proxy
pumps and the MCP WebSocket client:

- Only `continuation`, `text`, `binary`, `close`, `ping`, and `pong` opcodes
  are accepted; reserved opcodes are protocol errors.
- Control frames must have `FIN=1` and payload length ≤125 bytes.
- Negative frame lengths (for example, a 64-bit length with the top bit set)
  are rejected before allocation.
- Client-to-server frames must be masked; server-to-client frames must be
  unmasked.
- Close frames must be 0 or ≥2 bytes, use an RFC-valid close code (1005/1006
  forbidden on the wire), and carry valid UTF-8 without NUL.
- Fragment reassembly rejects unexpected continuations, new data frames during
  fragmentation, excessive fragment counts (`DefaultMaxFragments`), and
  reassembled messages beyond the configured maximum.

### 2.4 SSE (`internal/httpstream`, `internal/mcp/transport`)

Both SSE parsers now enforce the same rules:

- Strip a leading UTF-8 BOM on the first line so a BOM cannot hide `data:`
  from inspection.
- Reject invalid UTF-8 and NUL bytes anywhere in a line.
- Reject control characters in `event:` and `id:` values.
- Fail closed on truncated events at EOF, oversized lines, and events whose
  data plus field values exceed the per-event limit.
- `httpstream.FormatEvent` rejects event/id injection and NUL data and
  normalizes raw CR in data to data-line boundaries.

### 2.5 Streaming inspection behavior

- Rolling windows (`httpstream.RollingWindow`) are per-stream (per SSE request,
  per WebSocket connection, per MCP bridge response) and bounded by
  `streaming_inspection.window_bytes`.
- Cross-boundary content is scanned as tail + current chunk before forwarding.
- Proxy SSE BLOCK stops the stream immediately; MCP SSE relay and HTTP bridge
  now stop the response stream after BLOCK instead of continuing with later
  events.
- BLOCK prevents the offending content and all later content from being
  forwarded; WARN still forwards with `executed`/allowed evidence; partial
  forwarding is recorded in decision metadata (`partial_forwarded`).
- Incomplete/truncated messages fail closed (`response_incomplete`,
  `response_size`, or `bad_request` for malformed SSE).

### 2.6 JSON-RPC / JSON

- `jsonscan.RejectDuplicateKeys` now fails closed on malformed JSON, trailing
  tokens, and invalid UTF-8 instead of returning nil.
- `RejectCaseFoldedAliases` rejects invalid UTF-8.
- `jsonrpc.ValidateMessage` rejects invalid UTF-8, duplicate/case-folded keys,
  trailing tokens, nesting beyond the limit, and non-scalar/oversized IDs.
- `jsonrpc.ParseMessages` re-validates UTF-8 and duplicate keys so parsing
  cannot accept input that validation rejects.
- `jsonrpc.ExtractFields` rejects invalid UTF-8 and trailing tokens.
- `mcp.canonicalIDKey` only accepts scalar string/number IDs, preventing
  parser-differential ID matching; `recoverTopID` only echoes valid scalar IDs
  up to 512 bytes.

### 2.7 TLS SNI metadata (`internal/proxy/sni.go`)

- Rejects duplicate SNI extensions, multiple `server_name` entries, malformed
  hostnames, truncated handshake/extension lengths, and inconsistent list
  lengths.
- ClientHello record read window is 32 KiB; any ClientHello that does not fit
  in the first record fails closed.
- SNI must exactly match the CONNECT target host (after lowercase/trailing-dot
  normalization), and SNI against an IP-literal target is rejected when it
  disagrees.

## 3. Adversarial & Regression Tests

Added Phase 8.4 tests across:

- `internal/protocol/httpguard_test.go` — framing/header/upgrade matrix,
  header bounds, response smuggling, two fuzz targets.
- `internal/proxy/phase8_4_test.go` — raw request smuggling/framing cases,
  chunked body consistency, duplicate identical CL normalization, malformed
  SSE (invalid UTF-8, BOM-hidden payload, three-chunk secret with post-BLOCK
  stop), WebSocket server/client protocol violations (masked server frame,
  reserved opcode, fragmented ping, 1-byte close, negative length overflow,
  unmasked client frame), SNI parser hardening, duplicate WS key header,
  oversized headers, ambiguous upstream response headers on forward and fetch,
  SNI fuzz target.
- `internal/mcp/phase8_4_test.go` — malformed MCP messages, duplicate
  inbound HTTP headers, SSE relay stop after BLOCK, malformed SSE event,
  smuggled upstream response.
- `internal/mcp/transport/phase8_4_test.go` — malformed SSE frames, ambiguous
  upstream response rejection, SSE fuzz target.
- `internal/mcp/jsonrpc/phase8_4_test.go` — parser discrepancy cases and fuzz
  target.
- `internal/httpstream/phase8_4_test.go` — malformed SSE, BOM consistency,
  event formatting injection, rolling window bounds.
- `internal/wsutil/phase8_4_test.go` — frame header/close payload matrix,
  fragmentation sequences, frame-header fuzz target.
- `internal/jsonscan/phase8_4_test.go` — fail-closed JSON validation and fuzz
  target.
- `internal/responseencoding/phase8_4_test.go` — encoding ambiguity, gzip bomb
  bound, fuzz target.

## 4. Known Limitations (Honest Scope)

- HTTP/3/QUIC and cleartext HTTP/2 (h2c) are not implemented; no protection is
  claimed for them.
- Opaque CONNECT tunnels (without TLS interception) carry encrypted bytes that
  Watchman cannot parse; only destination authorization and SNI matching apply.
- Go's HTTP/1 server normalizes duplicate identical `Content-Length` and
  CL+TE before the handler. Watchman re-frames outbound bodies from the exact
  inspected bytes, which removes smuggling ambiguity for supported paths, but
  raw header bytes cannot be re-inspected after Go's parser.
- SNI extraction requires the ClientHello to fit in the first TLS record within
  32 KiB; fragmented TLS handshake records fail closed.
- Streaming detection horizon is bounded by `window_bytes`; content separated
  by more than the configured window is intentionally not correlated.
