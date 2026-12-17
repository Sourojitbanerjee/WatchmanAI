# Advanced Content Inspection (Stage 7A)

Stage 7A extends the existing `internal/scanner` engine. It does not replace existing DLP patterns, validators, decoding or redaction.

## Detection coverage

- Existing built-in and immutable core patterns continue to cover API keys, tokens, cloud keys, database URL credentials, private keys, JWT, credential assignments and financial identifiers.
- New checksum-validated cryptocurrency address patterns:
  - **Bitcoin Bech32 Address** validates BIP-173/BIP-350 polymod checksum, witness version and program length for `bc1`/`tb1` addresses.
  - **Bitcoin Base58 Address** validates Base58Check checksum and version `0x00` (P2PKH) or `0x05` (P2SH) with a 20-byte payload.
  - **Ethereum Address** validates a 0x-prefixed 20-byte address. Mixed-case input must match the EIP-55 Keccak-256 checksum; uniform-case (including all-lowercase tool output) is accepted per EIP-55 convention. Keccak-256 is implemented locally (legacy Keccak padding) with no new dependency.
  - **Solana Address** decodes Base58 and requires exactly 32 bytes. Solana addresses have no EIP-55-style checksum, so the built-in pattern is keyword-scoped (`solana`, `sol`, `wallet`, `address`, `spl`) to limit false positives.
- Existing BIP-39 seed phrase validation (`seedprotect` + checksum) remains unchanged.
- Custom patterns may use validators `bech32`, `base58check`, `eip55` and `solana` in addition to the existing validators.
- All address patterns use the existing finding redaction path; matched addresses are redacted before findings, evidence and logs.

## Content entropy for structured text

`scanner.ScanContentEntropy(text, minLen, threshold)` tokenizes text on whitespace, JSON punctuation, assignment delimiters and quotes. This isolates values such as `{"secret":"<token>"}` that `strings.Fields` would keep attached to the key and quotes.

Guards reduce false positives:

- UUIDs are skipped.
- 32–128 character hex tokens are skipped when nearby text names a hash or digest (`sha256`, `md5`, `digest`, `commit`, `integrity`, `hash`, and similar).
- Tokens that are mostly letters (prose words) or have fewer than two character classes (upper, lower, digit) are skipped.
- URL schemes and tokens above the input cap are skipped.

The same detector runs for HTTP request bodies and MCP tool arguments/results when `request_body_scanning.content_entropy_enabled` is true.

## Cross-fragment inspection

- Adjacent JSON string leaves are reassembled in bounded rolling joins of up to 1024 bytes and 256 candidates. A credential split as `["ghp_...", "..."]` is detected as `json_fragment_join`.
- Existing split-hex reassembly, whitespace-compacted, dotless-hostname and segment decoding remain active.
- MCP SSE and WebSocket rolling inspection in Stage 7B provides cross-event and cross-message detection for streams.

## Resource bounds

| Limit | Value |
|---|---|
| Content entropy input cap | 8 MiB (`MaxContentEntropyInput`) |
| Content entropy hits per scan | 32 |
| Decode candidates per scan | 4096 (8192 across HTML phases) |
| Cumulative decoded bytes | 8 MiB |
| Maximum decode rounds | 16 |
| HTML entity decode passes | 16 |
| JSON fragment candidates | 256 |
| JSON fragment window | 1024 bytes |
| Response scan size | `response_scanning.max_scan_bytes` (default 10 MiB) |
| JSON depth/nodes | `jsonscan.MaxNestingDepth` / `jsonrpc.DefaultMaxNodes` |

Oversized JSON or decode-budget exhaustion returns `InspectionIncomplete` and blocks through the existing decision engine. It is never reported clean.

## Redaction and policy

- Matches use `finding.RedactValue` before they reach findings, evidence or logs.
- Redaction for requests uses the existing `redact.JSONPayload` and `redact.StringWithScanner`.
- All findings still pass through `decision` and the enforcement adapter. Emergency kill switch, containment and approval precedence are unchanged.

## Limitations

- Solana address validation is format-only (no checksum exists) and depends on keyword context for default detection; addresses without nearby keywords are not flagged unless a custom pattern removes `keywords`. EIP-55 uniform-case addresses are accepted without checksum verification by design.
- Lowercase 0x-prefixed 64-hex private keys are not treated as Ethereum addresses (address regex requires exactly 40 hex characters).
- Cross-fragment detection in buffered JSON is bounded to adjacent string values and the configured window; values far apart in a payload are not joined.
- UTF-16/Unicode normalization uses the existing bounded decoder; deeply nested encodings beyond the decode budget fail closed as incomplete.
- False positives are possible for random-looking identifiers that meet entropy and character-class thresholds. Use `request_body_scanning.content_entropy_action: warn` or exclusions for known benign systems.
