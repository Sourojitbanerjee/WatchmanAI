# MCP Security and Tool-Call Intelligence (Stage 7C)

Stage 7C extends the existing MCP inspector, tools scanner and chain matcher. It does not replace MCP transports.

## Tool description and metadata poisoning

Existing checks remain: hidden XML/tag directives, shadowing, concealment, credential handover, Unicode Tags, bidi/zero-width findings, misleading `readOnlyHint` annotation, response-scanner prompt injection, rule-bundle poison rules and canonical-hash drift detection.

New checks:

- **Secrets in definitions:** credential patterns from `ScanTextForDLP` are checked against tool name, title, description, schemas, annotations and `_meta`. Financial number false positives (SSN, card, IBAN) are skipped for tool metadata. Findings use the rule `tool_poison_secret:<PatternName>` and redacted evidence.
- **Schema structure:** malformed JSON or duplicate/folded keys in `inputSchema`/`outputSchema` produce `tool_schema_malformed`; schemas over 256 KiB produce `tool_schema_oversized`.
- **External schema references:** `$ref`/`$schema` values starting with `http://` or `https://` produce `tool_schema_external_ref` (critical), preventing remote schema injection or SSRF-style schema fetch assumptions.
- **Sensitive parameters:** property names matching system prompt/instruction, auth token, API key, secret, password, private key, SSH key, credential, environment, `__proto__`, `prototype` or `constructor` produce `tool_schema_sensitive_parameter`.

Description prompt injection still goes through `scanner.ScanResponseWithSuppress` so detections are consistent with Stage 7A/7B.

## Persistent tool baseline and rug-pull drift

- In-memory baselines remain the default for per-session use.
- Set `mcp_tool_scanning.persist_baseline: true` to load and save a canonical SHA-256 baseline under `mcp_tool_policy.quarantine_dir`, with file name `tool-baseline-<hash-of-target>.json` (target is the upstream URL or joined subprocess command).
- Baseline files are read with `securefile` (size cap 4 MiB, symlink rejection) and written atomically with `atomicfile.Write` at `0600`.
- The first `tools/list` seeds the baseline. Later mutations produce `tool_definition_drift`; new tools under `new_tool_admission: withhold` are withheld.
- Explicit approval: `watchman mcp baseline approve --config watchman.yaml --target <target> --input tools-list.json`, and `watchman mcp baseline status --config watchman.yaml --target <target> [--json]`.
- A malformed or oversized persisted baseline fails startup of the inspector (fail closed) instead of silently starting a fresh baseline.

This detects drift between registrations or sessions when the baseline is seeded or approved by the operator. It does not claim cryptographic server identity: identity is the operator-supplied target string and canonical tool content hashes only.

## Tool argument and output inspection

- Arguments and results are scanned by the existing URL/SSRF, Unicode, DLP and prompt-injection scanners. Content entropy (Stage 7A) also runs on MCP argument/result text when enabled in config.
- Inbound results are scanned before they are returned to the agent; response stripping remains supported when `response_scanning.action: strip`.
- Inspection happens inside `InspectRequest` before the forwarded request is sent and inside `InspectResponse` before the result reaches the agent.

## Tool-call chain and taint analysis

Event-based chain detection is unchanged: per-session bounded history, configurable patterns, `max_gap`, built-in `read-then-exec`, `read-write-send`, `env-then-network`, `write-execute`, `write-persist`, `persist-network` and lethal-trifecta sequences.

New hash-only taint flow:

- After a `tools/call`, `resources/read` or `prompts/get` result is scanned, secret-like tokens (16–512 bytes, letters and digits, bounded to 512 tokens per output) are hashed with a per-matcher random salt and stored per session with an expiry (`tool_chain_detection.taint_ttl_seconds`, default 900).
- Before a `tools/call` for a network/exec/persist/write tool, argument tokens are hashed and compared. A match produces `tainted-output-exfiltration` with the configured `tool_chain_detection.action`.
- Only salted SHA-256 hashes are stored; plaintext secret values are never retained by the chain matcher.
- Session state is isolated and bounded (256 hashes per session, 4096 sessions, TTL expiry). `DeleteSession` clears it.

Limitations:

- Taint matching is exact-token hash matching. Re-encoded secrets (for example base64 inside arguments) are caught by the scanner's encoded DLP inspection, not by taint matching.
- Very short or low-entropy secret values are not tainted to avoid matching common tokens.
- Taint coverage is bounded to tokens in the latest tool output and the configured TTL.

## Configuration summary

```yaml
version: 1
streaming_inspection:
  enabled: true
  action: block
  max_event_bytes: 1048576
  max_total_bytes: 10485760
  window_bytes: 512
  max_events: 100000
  idle_timeout_seconds: 60
mcp_tool_scanning:
  detect_drift: true
  persist_baseline: true
  new_tool_admission: withhold
tool_chain_detection:
  enabled: true
  action: warn
  max_gap: 3
  taint_ttl_seconds: 900
```

All new fields keep safe defaults and are validated by `config.Validate()`.
