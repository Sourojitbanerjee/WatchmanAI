# Response and Streaming Security (Stage 7B)

Stage 7B adds bounded inspection for streaming responses and cross-boundary content. Buffered HTTP responses, WebSocket frames and MCP results continue to use `scanner.ScanResponseWithSuppress` and `scanner.ScanTextForDLP`; there is no second detector.

## HTTP SSE streaming

When a forward-proxy `/fetch`-free response has `Content-Type: text/event-stream` and `streaming_inspection.enabled` is true, `proxy.streamHTTPResponseSSE` relays events one at a time:

1. Response compression is decoded with existing limits.
2. `httpstream.SSEReader` parses events with `max_event_bytes` as the line and event cap. Multiple `data:` lines are joined with `\n`.
3. A `httpstream.RollingWindow` keeps the last `window_bytes` of prior event text. The combined tail plus current event is scanned for prompt injection and inbound DLP.
4. Clean or WARN events are forwarded with SSE framing, flush after each event. WARN findings are recorded once per unique rule set and remain `WARN`, not `BLOCK`.
5. On BLOCK the stream stops forwarding. If no event was sent yet, Watchman returns an HTTP 403 JSON error. If events were already sent, Watchman emits an SSE `event: error` frame and closes the logical stream. The receipt outcome is the valid value `blocked`; the signed receipt `reason` records a `[watchman_stream: partial_forwarded=true|false]` marker, and decision metadata records `partial_forwarded`.
6. Incomplete or truncated SSE, oversized events, total-byte overflow, event-count overflow, idle timeout, unsupported encoding and evidence failure fail closed.

`streaming_inspection.action: strip` is treated as block for streams because a match that spans event boundaries cannot be safely spliced. This is explicit fail-closed behavior.

## MCP SSE

`mcp.HTTPHandler.relaySSEResponse` keeps per-event `InspectResponse` inspection, request ID correlation and JSON-RPC error responses. It also keeps a rolling window over extracted JSON-RPC text values (excluding `jsonrpc`, `method`, and `id` fields). A prompt injection or secret split across adjacent SSE events is blocked with a JSON-RPC error event; the malicious event is not forwarded. Limits reuse `streaming_inspection.max_event_bytes`, `max_total_bytes`, `max_events` and `streaming_inspection.window_bytes`.

## WebSocket cross-message inspection

WebSocket text messages are inspected after frame reassembly. In addition, each direction keeps a rolling window of `window_bytes` across messages. This catches content split across adjacent WebSocket messages. WARN findings are not repeated for every following message. A BLOCK closes the connection with policy-violation close frame.

## Buffered responses remain

- Non-SSE HTTP responses are still buffered and inspected by `InspectHTTPResponse`; responses above `response_scanning.max_scan_bytes` or `fetch_proxy.max_response_mb` are blocked, not treated as clean.
- MCP stdio/HTTP JSON responses are bounded by `MaxMessageBytes`; malformed or oversized content fails closed.
- Request bodies and multipart limits are unchanged.

## Partial forwarding and limits

- **Detection horizon:** a payload split across more than `window_bytes` of preceding stream content cannot be reassembled. Default `window_bytes` is 512 bytes. Increase it only with the memory cost in mind (bounded by `[32, 65536]`).
- **Partial forwarding:** once the first clean event or message is forwarded, Watchman cannot retract it. A later block is therefore a partial-forward block. The signed receipt schema has structured `evidence_metadata` for evidence finalization but no dedicated partial-block outcome; Watchman keeps the valid `blocked` outcome and persists the streaming marker in the signed `reason` field as `[watchman_stream: partial_forwarded=true]`.
- **WebSocket termination:** a close handshake or policy block records its own receipt. An abrupt disconnect, client cancellation, or idle/max-connection timeout records one `execution_failed` receipt with `stream_cancelled=true`, `partial_forwarded`, and `stream_timeout=true` for timeouts.
- **Rolling window semantics:** memory per stream is O(`window_bytes`) plus one event/message. It is never the full stream.
- **Event/total caps:** defaults are 1 MiB per event, 10 MiB total, 100000 events and 60 second idle timeout. Requests over a cap fail closed.
- **Idle timeout:** implemented for HTTP SSE by closing the upstream body; a read that times out fails closed.
- **Client disconnect:** writes fail and the stream stops without marking upstream content as blocked if no violation occurred. Evidence records the valid outcome `execution_failed` with `stream_cancelled=true` and `partial_forwarded` in decision metadata and in the signed receipt `reason` marker (`[watchman_stream: stream_cancelled=true partial_forwarded=...]`).
- **Upstream disconnect/truncation mid-event:** fails closed and records outcome `blocked` with `partial_forwarded` metadata and the signed receipt `reason` marker when earlier content was forwarded.
- **Compression:** compressed SSE is decoded with existing response encoding limits before parsing.
- **Unsupported content types / malformed structured content:** handled by existing buffered policy. Streaming does not silently mark non-decodable content safe.

## Fuzzing

`FuzzSSEReader` in `internal/httpstream` feeds arbitrary bytes to the SSE parser and asserts bounded event size. `FuzzContentEntropy` fuzzes tokenization bounds. `FuzzKeccak256` exercises arbitrary input lengths and determinism of the local Keccak-256 implementation.
