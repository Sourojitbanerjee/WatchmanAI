# Watchman Verifiable Evidence Architecture (Phase 5)

Phase 5 turns Watchman's mediation and enforcement decisions into tamper-evident, cryptographically signed, offline-verifiable security evidence without rewriting Phase 1–4 policy evaluation or detection scanners.

## 1. Design Principles

1. **Reuse Without Duplication**:
   - Decision construction and precedence stay in `internal/decision` and `internal/enforce`.
   - Ed25519 key generation, loading, fingerprinting, and strict purpose enforcement stay in `internal/signing` (`PurposeReceiptSigning = "receipt-signing"`).
   - PII/secret scrubbing reuses `internal/redact`, `internal/scanner`, and `internal/normalize`.
   - Safe filesystem primitives reuse `internal/atomicfile`, `internal/securefile`, `internal/secperm`, and `internal/jsonscan`.
2. **Hash-Chain Integrity vs. Cryptographic Authenticity**:
   - A continuous SHA-256 hash chain (`prev_entry_hash` -> `entry_hash` and `prev_receipt_hash` -> `receipt_hash`) demonstrates sequential consistency against accidental corruption or casual post-hoc insertion/deletion *assuming the attacker did not rewrite the chain from the first edited record onward*.
   - Only Ed25519 digital signatures bound to pinned trusted public keys with `signing_key_purpose: "receipt-signing"` prove that an authentic Watchman holder of the private key produced those receipts.
   - `internal/evidence` always tracks and reports both flags separately (`ChainIntact` vs. `AuthenticityVerified`) and never treats an unsigned valid hash chain as `VALID` (`INCOMPLETE` when unsigned, `UNTRUSTED` when no trusted key matches, `INVALID` when cryptographic or structural checks fail).
3. **Fail-Safe Persistence Semantics**:
   - Watchman never silently repairs corrupt segments or fabricates missing chain links.
   - `Engine.RecordDecision` honors `evidence.recording_policy` (`all`, `blocks_only`, `security_events`, `none`) and `evidence.fail_policy`:
     - `fail_closed`: durable receipt persistence failure returns an `evidence_failure` error to MCP/proxy/exec callers so unrecorded actions do not silently proceed under an unattested bypass. If remote delivery fails after an allowed operation, a second signed correction receipt records `BLOCK`/`blocked` with structured `evidence_metadata` that supersedes the allowed receipt.
     - `warn`: emits an `evidence_persist_error` audit record while keeping primary security blocks (`BLOCK`, `CONTAIN`, `KILL_SWITCH`, `REQUIRE_APPROVAL`) enforced.
   - Receipts are never auto-persisted into shared default user home directories when `evidence.storage_path` is empty; operators enable storage via YAML (`evidence.storage_path` / legacy `flight_recorder.dir`) or explicit CLI flags (`--evidence-dir`).
4. **Action vs. Decision vs. Outcome Separation**:
   - Every `Receipt` distinguishes `requested_operation`, `verdict` (`ALLOW`, `WARN`, `BLOCK`, `REQUIRE_APPROVAL`, `CONTAIN`, `KILL_SWITCH`), and `outcome` (`intended`, `allowed`, `blocked`, `approval_required`, `contained`, `kill_switched`, `executed`, `execution_failed`).

## 2. Package Architecture

| Package | Responsibility |
|---|---|
| `internal/decision` | Shared `EvidenceInput` and `EvidenceRecorder` contract decoupling transport boundaries from receipt formatting and storage |
| `internal/receipt` | Versioned `Receipt` schema, strict JSON decoding (`jsonscan`), URL/DLP secret scrubbing, `CanonicalCoreBytes()`, domain-separated `receipt_hash`, Ed25519 `Sign` / `VerifySignature` (`receipt-signing`) |
| `internal/flightrecorder` | Bounded append-only JSONL segment storage with lifetime-exclusive writer ownership (non-blocking OS lock + in-process registry), diagnostic writer lease with crash-safe replacement, retention `manifest.json`, optional signed `checkpoints.jsonl`, `fsync_policy`, and strict startup validation |
| `internal/evidence` | Offline independent verifier (`VerifyPath`, `VerifyBytes`) and redacted `json`/`jsonl` exporters (`Export`, `BuildExportReport`) |
| `internal/enforce` | `Engine.RecordDecision` lifecycle bridge connecting `approval`, `killswitch`, `containment`, `proxy`, `mcp`, and `exec` to `flightrecorder` |
| `internal/cli/evidence` | `watchman evidence {record, verify, inspect, export, status}` offline and operator subcommands |

## 3. Runtime Integration Map

```text
  HTTP (/fetch, Forward, CONNECT, TLS MITM, WS) ──▶ proxy.emitDecision ─────┐
  MCP / A2A (stdio, HTTP/SSE, WebSocket)          ──▶ mcp.Inspector        ├──▶ enforce.Engine.RecordDecision
  Approvals / Containment / KillSwitch lifecycle  ──▶ Engine hooks         │         │
  Managed Subprocesses (`watchman exec`)          ──▶ pre/post outcome     ┘         ▼
                                                                           receipt.FromDecision
                                                                                     │ (sanitize + hash + Ed25519)
                                                                                     ▼
                                                                           flightrecorder.Recorder
                                                                           (segments/seg-XXXXXX.jsonl + fsync)
```

## 4. Known Limitations & Threat Assumptions

- **Compromised Host Root / Signing Key**: If an attacker gains write access to the private `receipt-signing` key or live host storage with ability to replace both trusted public keys and logs, they can forge a valid signed log. Store private keys offline/HSM-backed where possible or ship sealed segments/checkpoints to independent write-once storage externally (Phase 6 SIEM/remote sinks).
- **Platform Filesystem Guarantees**: POSIX `0600`/`0700` file/directory checks, `O_NOFOLLOW`, and a lifetime non-blocking OS `flock` protect local files on Unix hosts (`darwin`, `linux`, BSDs). On Windows, a lifetime non-blocking `LockFileEx` lock is implemented but not runtime-validated, and POSIX permission bits are not enforced; configure NTFS ACLs explicitly. Other non-Unix platforms without advisory locking rely on the in-process owner registry and cannot enforce cross-process exclusion. On `js/wasm`, filesystem flight-recorder persistence is unsupported cleanly.
- **Process Boundary vs. Upstream Observability**: When `mcp` or `proxy` forwards an allowed request to an external server whose response never returns (network reset/timeout), Watchman has an `"allowed"` request receipt rather than a fabricated `"executed"` outcome receipt.
