# Watchman Flight Recorder Architecture & Operations

`internal/flightrecorder` provides local, append-only, crash-conscious persistence for signed Watchman receipts.

## 1. Storage Layout

```text
<storage_path>/
  recorder.lock            # 0600 lifetime-exclusive non-blocking OS lock anchor
  recorder.lease           # 0600 diagnostic writer metadata (never authoritative)
  manifest.json            # 0600 retention pruning state anchor
  checkpoints.jsonl        # 0600 periodic chain state checkpoints (optional Ed25519 signed)
  segments/                # 0700 directory
    seg-000001.jsonl       # 0600 sealed or active JSONL entries
    seg-000002.jsonl       # 0600 rotated segment after max_entries_per_file
```

## 2. Concurrency & Filesystem Safety

- **Lifetime-exclusive writer ownership**: `Open` registers the canonical directory in an in-process owner registry and acquires a non-blocking exclusive OS file lock on `recorder.lock` (`flock(LOCK_EX|LOCK_NB)` on Unix, `LockFileEx` with `LOCKFILE_FAIL_IMMEDIATELY` on Windows). The lock is held until `Close` or process exit. A second live writer, in the same process or another cooperating process, fails with `ErrWriterActive`; it never writes to the active writer's lease. Failed `Open` paths release both the registry entry and the OS lock.
- **Crash recovery and stale lease protection**: The OS kernel releases the lock when a writer crashes. `recorder.lease` is written only after the lock is held and contains diagnostic fields (`schema_version`, `owner_id`, `pid`, `hostname`, `started_at_utc`, `lock_authority`, `lease_authority`). Ownership decisions never read lease contents or timestamps. A stale or corrupt lease left by a crashed writer is ignored and atomically replaced after the next writer acquires the OS lock; clean `Close` removes the lease while still holding the lock. The lease is not a distributed lock and does not coordinate network filesystems.
- **Concurrency within one writer**: `Recorder.mu` serializes concurrent goroutines sharing one `Recorder` handle; per-write file locking is no longer needed because ownership is exclusive for the recorder lifetime.
- **Symlink & Mode Validation**: On `Open` and rotation, `flightrecorder` inspects directory/file `Lstat` metadata (`NoSymlink`, regular file check on Unix, `0700` dir / `0600` file ceilings) and returns `ErrUnsafeStoragePath` on unsafe targets or symlink substitution attempts.
- **No Silent Repair on Recovery**: On restart after a crash or incomplete write, `Open` validates existing segments line by line:
  - Missing trailing newline (`\n`) -> returns `ErrCorruptEvidence` (`truncated trailing entry`) rather than quietly truncating or hiding damage.
  - Modified hashes, broken `prev_entry_hash`, duplicate sequence numbers, missing sequences, or secret leaks -> fails closed (`ErrCorruptEvidence`).
  - Operators must verify and quarantine/rotate damaged storage explicitly rather than trusting silently patched logs.

## 3. Durability (`fsync_policy`)

| Policy | Behavior | Tradeoff |
|---|---|---|
| `every_entry` | `file.Sync()` invoked after every appended entry | Highest durability; each recorded event survives sudden host power loss prior to returning `AppendReceipt` |
| `checkpoint` (default) | `Sync()` runs at `checkpoint_interval` boundaries, segment rotations, and `Close()` | High throughput with bounded checkpoint crash window |
| `none` | Relies on OS page cache writes; syncs only on explicit `Close()` | Lowest latency; susceptible to OS crash data loss for buffered entries |

Note: Under `evidence.fail_policy: fail_closed`, an `AppendReceipt` or `Sync()` error propagates to callers (blocking the underlying MCP/proxy/subprocess action with `blockreason.EvidenceFailure`).

## 4. Segment Rotation, Retention & Storage Bounds

1. **Rotation**: When an active segment reaches `max_entries_per_file` (default `10000`), `Recorder` fsyncs the closed segment, writes an optional checkpoint, and opens the next monotonically numbered segment `seg-(N+1).jsonl`.
2. **Retention Pruning**: If `maximum_storage_bytes` (default `100 MiB`) would be exceeded by an append, oldest **closed** sealed segments whose last entry timestamp exceeds `retention_days` (default `30`) are pruned atomically:
   - First, `manifest.json` is atomically updated (`atomicfile.Write`) with `pruned_through_sequence`, `pruned_anchor_entry_hash`, and `pruned_anchor_receipt_hash`.
   - Next, the expired sealed segment file is removed.
   - During subsequent offline verification, `evidence.VerifyPath` anchors the first retained entry directly against `manifest.json`, distinguishing legitimate retention aging from malicious log deletion.
3. **Storage Exhaustion**: If all remaining sealed segments are still within `retention_days` (or the single active segment hits the cap), `AppendReceipt` refuses the write with `ErrStorageExhausted` rather than deleting active retention evidence.
4. **Unlimited Retention (`retention_days: 0`, `maximum_storage_bytes: 0`)**: Disables age pruning or byte capping when explicitly configured as `0`.

## 5. Failure Handling & Runtime Recovery Runbook

If `Open` fails with `ErrWriterActive`, stop the second process and ensure only one writer uses the evidence directory. If `Open` fails with `ErrCorruptEvidence` or runtime actions block with `evidence_failure`:
1. Run `watchman evidence verify <storage_path> --pub <key.pub> --json` offline to locate the exact corrupted segment, sequence number, or line.
2. Preserve a forensic copy of `<storage_path>` for incident investigation.
3. Export verified pre-corruption records via `watchman evidence export <storage_path> --format json --output ./forensics/ --pub <key.pub>`.
4. Provision a fresh clean `--evidence-dir` (or repair permissions to `0700`/`0600`) before restarting Watchman.
