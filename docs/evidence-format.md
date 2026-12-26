# Watchman Evidence & Receipt Format Specification

Watchman defines versioned JSON schemas across `internal/receipt` (current
`schema_version: 2`, with backward-compatible verification of legacy
`schema_version: 1`) and `internal/flightrecorder` (`schema_version: 1`).

## 1. Canonical Action Receipt (`Receipt`)

Every receipt encodes fixed, deterministic UTF-8 JSON via `CanonicalCoreBytes()`
and `CanonicalBytes()` using `encoding/json.Encoder` with `SetEscapeHTML(false)`
over ordered Go struct fields.

| Field | JSON Key | Type | Notes |
|---|---|---|---|
| Schema version | `schema_version` | `int` | Current `2` (`receipt.CurrentSchemaVersion`); legacy `1` still decodes and verifies with v1 domain prefixes |
| Receipt ID | `receipt_id` | `string` | `rcp_` + 24 hex chars (random 96-bit ID) |
| Event ID | `event_id` | `string` | `evt_` + 24 hex chars (or caller-provided unique ID) |
| Timestamp | `timestamp` | `string` | UTC `RFC3339Nano` |
| Agent ID | `agent_id` | `string` | Omitted if empty; secret-scrubbed |
| Session ID | `session_id` | `string` | Omitted if empty; secret-scrubbed |
| Transport | `transport` | `string` | e.g., `fetch`, `forward`, `connect`, `ws`, `mcp_stdio`, `mcp_http`, `a2a`, `subprocess` |
| Action category | `action_category` | `string` | `network_egress`, `mcp_mediation`, `a2a_mediation`, `tool_invocation`, `websocket_frame`, `process_execution`, `approval_lifecycle`, `containment_lifecycle`, `killswitch_lifecycle`, `policy_enforcement`, `operator_recorded` |
| Requested operation | `requested_operation` | `string` | e.g., `GET`, `CONNECT`, `tools/call:read_file`, `exec` |
| Target | `target` | `string` | URL normalized with `normalize.URLInput` (userinfo removed, sensitive query params masked) or tool/host target |
| Arguments digest | `args_digest` | `string` | `sha256:<64-lowercase-hex>` canonical argument/request digest |
| Verdict | `verdict` | `string` | `ALLOW`, `WARN`, `BLOCK`, `REQUIRE_APPROVAL`, `CONTAIN`, `KILL_SWITCH` |
| Outcome | `outcome` | `string` | `intended`, `allowed`, `blocked`, `approval_required`, `contained`, `kill_switched`, `executed`, `execution_failed` |
| Policy ID | `policy_id` | `string` | Canonical policy SHA-256 hash when bound |
| Rule ID | `rule_id` | `string` | Triggered rule identifier |
| Reason code | `reason_code` | `string` | Watchman `blockreason.Reason` |
| Reason | `reason` | `string` | Redacted human summary; streaming decisions still append a signed text marker such as `[watchman_stream: partial_forwarded=true]` |
| Redacted findings | `redacted_findings` | `[]RedactedFinding` | `id`, `scanner`, `rule_id`, `category`, `severity`, `action`, `location`, `reason`, `redacted_evidence`, `immutable` |
| Evidence metadata | `evidence_metadata` | `object` | Optional schema v2 structured metadata; rejected on v1 receipts |
| Previous receipt hash | `prev_receipt_hash` | `string` | `sha256:<64-hex>`; genesis is 64 zeros (`sha256:0000...`) |
| Receipt hash | `receipt_hash` | `string` | `sha256( core-prefix \|\| CanonicalCoreBytes )` using v2 prefix for current receipts and v1 prefix for legacy receipts |
| Signing algorithm | `signing_alg` | `string` | `"Ed25519"` when signed |
| Key purpose | `signing_key_purpose` | `string` | `"receipt-signing"` (`signing.PurposeReceiptSigning`) |
| Signer fingerprint | `signing_key_fingerprint` | `string` | `sha256:<64-hex>` of public key bytes |
| Digital signature | `signature` | `string` | Base64 standard Ed25519 signature over `signature-prefix \|\| CanonicalCoreBytes` |

Domain-separated prefixes:

- Schema v2 (current): core `watchman-receipt-core-v2\x00`, signature
  `watchman-receipt-sig-v2\x00`.
- Schema v1 (legacy compatibility): core `watchman-receipt-core-v1\x00`,
  signature `watchman-receipt-sig-v1\x00`.

### Structured evidence metadata (schema v2)

`evidence_metadata` is signed and hashed inside the canonical core:

```json
{
  "version": 1,
  "finalization": "remote_delivery_failure",
  "supersedes_receipt_id": "rcp_...",
  "supersedes_receipt_hash": "sha256:...",
  "delivery_policy": "fail_closed"
}
```

- `version` is `1` (`receipt.EvidenceMetadataVersion`).
- `finalization` is a closed enum. The current value,
  `remote_delivery_failure`, records that an initially allowed operation was
  blocked because remote evidence delivery failed under `fail_closed`.
- `supersedes_receipt_id` and `supersedes_receipt_hash` bind the correction
  receipt to the superseded allowed receipt.
- `delivery_policy` records `fail_closed` (or `best_effort` when accepted by
  validation).
- Changing any metadata field changes both `receipt_hash` and the Ed25519
  signature. Unknown metadata versions, missing supersession links, legacy v1
  receipts containing metadata, and unsupported policy values fail closed.

When remote delivery fails under `fail_closed` for an allowed operation,
`Engine.RecordDecision` appends a second chained receipt with `verdict: BLOCK`,
`outcome: blocked`, `reason_code: evidence_failure`, and the metadata above,
then returns the `evidence_failure` error. The original allowed receipt remains
in the append-only chain for audit history, and the final signed record and its
metadata state the operation's final blocked outcome.

## 2. Flight-Recorder Segment Entry (`Entry`)

Stored as one line per JSON object in `segments/seg-000001.jsonl`:

| Field | JSON Key | Notes |
|---|---|---|
| Schema version | `schema_version` | `1` (`flightrecorder.CurrentEntrySchemaVersion`) |
| Sequence | `sequence` | Strictly contiguous `1, 2, 3, ...` (or continuing past `manifest.json` prune anchor) |
| Timestamp | `timestamp` | UTC `RFC3339Nano` |
| Receipt ID | `receipt_id` | Must match `entry.Receipt.ReceiptID` |
| Receipt digest | `receipt_digest` | `sha256:<64-hex>` matching `Receipt.ReceiptHash` and `Receipt.ComputeHash()` |
| Previous entry hash | `prev_entry_hash` | Genesis zero-hash for seq 1, or previous entry's `entry_hash` |
| Entry hash | `entry_hash` | `sha256( "watchman-recorder-entry-v1\x00" \|\| CanonicalEntryCoreBytes )` |
| Signature reference | `signature_ref` | `{signed, alg, key_purpose, key_fingerprint, signature_sha256}` bound into `entry_hash` |
| Receipt | `receipt` | Embedded canonical `Receipt` (schema v2 current, schema v1 legacy accepted) |

## 3. Auxiliary Storage Artifacts

- **`recorder.lock`**: Lifetime-held OS advisory lock file (`0600` on Unix).
  One process owns the evidence directory from `Open` until `Close` or process
  exit; a second live writer fails with `ErrWriterActive`.
- **`recorder.lease`**: Diagnostic writer metadata (`schema_version`, `owner_id`,
  `pid`, `hostname`, `started_at_utc`, lock/lease authority). It is not used for
  ownership decisions. It is removed on clean `Close`; a stale lease left by a
  crash is overwritten after the kernel releases the lock and the new writer
  acquires ownership.
- **`manifest.json`**: Tracks retention pruning boundaries (`schema_version`,
  `pruned_through_sequence`, `pruned_anchor_entry_hash`,
  `pruned_anchor_receipt_hash`, `last_pruned_at`).
- **`checkpoints.jsonl`**: Optional periodic snapshots (`schema_version`,
  `sequence`, `entry_hash`, `receipt_hash`, `segment_file`, `timestamp`,
  optional Ed25519 signature under domain
  `"watchman-recorder-checkpoint-v1\x00"`).

## 4. Strict Decode & Redaction Invariants

- All JSON decoding flows through `jsonscan.DecodeStrict`, which rejects
  duplicate JSON keys, case-folded collisions, unsafe numbers, unknown struct
  fields, nesting depths above limit, and malformed UTF-8.
- Pre-build and post-build secret scanning checks URLs, reasons, targets,
  identities, metadata fields, and findings; raw credentials matching bearer
  headers, API token patterns, PEM private keys, or userinfo credentials cause
  `ErrSecretLeak` before serialization.
