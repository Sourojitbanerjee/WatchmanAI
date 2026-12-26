# Offline Evidence Verification & Export Guide

Watchman evidence verification (`internal/evidence` / `watchman evidence verify`) is strictly offline and independent of any running Watchman daemon, Admin API, or configuration state.

## 1. Classification Semantics

Watchman never collapses verification results into a generic pass/fail boolean:

| Status | Meaning | Typical Causes |
|---|---|---|
| `VALID` | All entries, hash chains, and required signatures succeeded against pinned trusted public keys with matching key purpose (`receipt-signing`). | Valid standalone signed receipt, or intact signed directory/segment chain matching `--pub` / configured keys. |
| `INVALID` | Structural, cryptographic, or hash-chain tampering or corruption was detected. | Modified field, recomputed digest mismatch, bad Ed25519 signature, wrong key purpose, deleted/reordered/duplicate sequence, broken `prev_entry_hash`/`prev_receipt_hash`, trailing truncated line, non-monotonic checkpoint, unsafe symlink, or permissive file mode under `--strict-permissions`. |
| `INCOMPLETE` | Existing records parsed and passed structural/hash checks, OR unsigned receipts exist, so completeness or signature origin cannot be certified. | Empty segment directory, all entries unsigned when signature proof is absent, `--require-signature` violated by unsigned entries, or segment numbers starting beyond sequence 1 without a matching `manifest.json` pruning anchor. |
| `UNTRUSTED` | Receipt schema, hashes, and signatures are well-formed, **but** no pinned public key matches `signing_key_fingerprint` (or signatures fail authentication because no trusted key verified them). | Verification run without `--pub` / `trusted_public_keys`, or evidence signed with an unrecognized/untrusted key. |
| `UNSUPPORTED` | Evidence uses an unsupported `schema_version` or `signing_alg`. | Receipt `schema_version` other than legacy `1` or current `2`, entry schema other than `1`, or non-`Ed25519` `signing_alg`. |

Status severity precedence (`INVALID > UNSUPPORTED > UNTRUSTED > INCOMPLETE > VALID`) ensures critical tampering never gets masked by milder gaps.

## 2. Hash-Chain Integrity vs. Cryptographic Authenticity

- **`ChainIntact`**: `true` when every entry present links deterministically via both `prev_entry_hash -> entry_hash` and `prev_receipt_hash -> receipt_hash`, sequence numbers have zero gaps or duplicates, and trailing bytes are clean (even if records are unsigned).
- **`AuthenticityVerified`**: `true` only when every verified event carries a valid Ed25519 signature produced under `signing_key_purpose: "receipt-signing"` by one of the verifier's trusted public keys (and `TotalEvents > 0` with no untrusted/invalid signatures or invalid checkpoint signatures).

An unsigned but hash-chained directory reports `ChainIntact: true`, `AuthenticityVerified: false`, and `Status: INCOMPLETE` (never `VALID`). Legacy `schema_version: 1` receipts verify with the original v1 domain prefixes; current `schema_version: 2` receipts verify with v2 prefixes and include signed structured `evidence_metadata` when a fail-closed correction receipt is appended.

## 3. Verifying Targets

`watchman evidence verify` auto-detects target kind:

1. **Directory (`./evidence/`)**:
   - Reads optional `manifest.json` (retention pruning anchor), all ordered `segments/seg-*.jsonl` files (detects gaps between segment files too), and optional `checkpoints.jsonl`.
   - Verifies that the first retained entry after a prune matches `manifest.PrunedThroughSequence + 1` and `manifest.PrunedAnchorEntryHash` / `PrunedAnchorReceiptHash`.
2. **Single Segment File (`./evidence/segments/seg-000001.jsonl`)**:
   - Validates every entry hash, sequence continuity, inner receipt hash, and signature continuity across the file.
3. **Standalone Receipt (`./receipt.json`)**:
   - Rejects unknown fields and duplicate keys via `DecodeStrict`, verifies `receipt_hash`, validates secret redaction safety, and verifies Ed25519 signature against trusted keys.

## 4. Key Management & Key Rotation

Generate dedicated `receipt-signing` keys:

```bash
watchman signing keygen --out receipt-2026 --purpose receipt-signing
```

Verify across key rotations by supplying both old and new public keys (`--pub receipt-2025.pub --pub receipt-2026.pub`, or `evidence.trusted_public_keys` in config). Every signed receipt records `signing_key_fingerprint`, allowing auditors to trace exact key eras without invalidating older verified segments.

**Important**: Keys generated with other purposes (e.g., `rules-official-signing` or `audit-signing`) are rejected by `LoadPrivateKeyFileForPurposeStrict` and `receipt.VerifySignature`.

## 5. Structured Forensic Export (`json` / `jsonl`)

```bash
watchman evidence export ./evidence/ --format json --output ./export/ --pub receipt.pub
watchman evidence export ./evidence/ --format jsonl --output ./export/ --verdict BLOCK --pub receipt.pub
```

Every export embeds:
- Top-level `verification_status`, `authenticity_verified`, `chain_intact`, and `anomalies`
- Explicit counters: `total_events`, `allowed_actions`, `blocked_actions`, `warning_events`, `approval_required_actions`, `containment_events`, `kill_switch_events`
- Exact breakdown of `verified_events`, `unverified_events`, and `invalid_evidence_count`
- `time_range` (`start` .. `end`) and `missing_or_broken_chain_entries`

Because verification runs unconditionally prior to export, unverified or tampered evidence can never be masqueraded as authenticated inside exported auditor artifacts.
