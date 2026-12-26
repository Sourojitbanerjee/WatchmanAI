# Remote Evidence Delivery (Phase 6A)

Remote delivery reduces the impact of a host compromise that can rewrite both
the local flight recorder and the signing keys on that host. Watchman forwards
each recorded entry, byte for byte, to configured destinations.

This protection depends on the receiver and its operator. Watchman cannot make
an untrusted destination trustworthy, and it cannot prove that a destination
kept the bytes it accepted.

## 0. Assurance levels (what each step actually proves)

| Level | Meaning | How Watchman reaches it |
|---|---|---|
| 1. Transmitted | The HTTP request left Watchman. | Local send succeeded. No proof of anything. |
| 2. Accepted | The destination returned a `2xx` response. | Response status only. |
| 3. Acknowledged | The destination echoed the idempotency key, record digest, and sequence. | `require_ack: true` with a receiver that returns the ack JSON. Proves the receiver parsed the record identity, **not** that it stored it. |
| 4. Cryptographically verified | The remote record carries a valid Ed25519 receipt signature from a trusted key, and its entry/receipt hashes match. | `watchman evidence verify-remote`. |
| 5. Independently preserved | The remote copy survives local compromise. | Depends entirely on receiver storage, access control, and retention. Watchman cannot verify this. |
| 6. Externally immutable | The remote copy cannot be deleted or altered before retention expires. | Requires object-lock/legal-hold/WORM or an append-only service. Watchman does **not** configure or verify object-lock, versioning, or legal holds, so plain S3-compatible storage must never be described as immutable. |

Watchman provides levels 1–4 and the instructions for 5–6. Level 5 and 6 are the
responsibility of the receiving system and its operator.

## 1. Guarantees

| Property | Behavior |
|---|---|
| Local evidence | Never modified, reordered, or truncated by forwarding. The local append happens first; forwarding reads the durable entry that was just written. |
| Record identity | `sequence`, `entry_hash`, `receipt_hash`, `prev_entry_hash`, `receipt_id`, `event_id`, timestamp, and signature metadata are forwarded verbatim inside the envelope. |
| Receipt format | No second envelope receipt schema. The `entry` field is the exact canonical JSON line stored locally, including the embedded receipt schema (`schema_version: 2`, with legacy `1` still verifiable). |
| Acknowledgement | A `2xx` response alone is not proof of storage. When `require_ack` is set, the receiver must echo the idempotency key, record digest, and sequence; the delivery is marked `verified` only then. Even then it proves the receiver parsed the record, not that it persisted it. Otherwise the delivery is stored as `delivered (unverified)`. |
| Idempotency | `sha256("watchman-evidence-idempotency-v1\x00" || sink || kind || sequence || receipt_hash)`. Retries and restarts reuse the same key, so receivers can deduplicate. |
| Transport | TLS 1.2 minimum, standard certificate verification. There is no skip-verify option. Plain HTTP is refused unless `allow_insecure_http` is explicitly set (a warning is emitted). TLS protects the hop to the receiver; it says nothing about what the receiver does with the record afterwards. |
| SSRF | Every resolved address is checked before `connect(2)`. Cloud metadata, link-local, multicast, and unspecified addresses are always refused. Loopback and private ranges are refused unless `allow_private_networks` is set. Redirects are limited to 2 and must stay on the same scheme and host. |
| Secrets | Bearer tokens and SigV4 credentials are read from `0600` files, never logged, never placed in URLs, and never included in error messages. |
| Retries | Exponential backoff with full jitter, bounded `max_attempts`, bounded `max_backoff_ms`, per-attempt `request_timeout_seconds`. |
| Queue | Bounded, persistent, one directory per sink, `0700` directories and `0600` files. A corrupt queue entry fails loudly; nothing is repaired silently. |
| Shutdown | Workers stop, in-flight deliveries finish, then pending records are delivered within the drain deadline. Records still undeliverable at the deadline stay on disk for the next start, and `Close` returns an error. |

## 2. Delivery policies

Configured with `evidence.remote.delivery_policy`.

### `best_effort` (default)

- Local recording always succeeds first.
- The entry is queued and delivered asynchronously.
- A full queue drops the new record, increments
  `watchman_evidence_delivery_failures_total`, and reports the error to the
  caller as a log-only failure.
- Protected operations continue. The operator must monitor queue depth and
  failure counters, because local-only evidence is not independently
  preserved.

### `fail_closed`

- The entry is enqueued and delivered synchronously, with retries, before the
  decision returns.
- If the configured persistence guarantee cannot be met, `RecordDecision`
  returns `evidence_failure`, and the protected operation does not proceed.
- If the local decision was initially allowed and remote delivery later fails,
  Watchman appends a second signed correction receipt for the same operation
  with `verdict: BLOCK`, `outcome: blocked`, `reason_code: evidence_failure`,
  and structured `evidence_metadata` (`finalization: remote_delivery_failure`,
  superseded receipt ID/hash, `delivery_policy: fail_closed`). The append-only
  chain keeps the original allowed receipt for audit history, while the final
  signed record states the blocked outcome. The correction is local-only
  because the remote destination is unavailable; remote replay may show only
  the superseded receipt until later local evidence is reconciled.
- **Emergency precedence is preserved.** `KILL_SWITCH` and `CONTAIN` decisions
  always proceed. A disk or network failure must never prevent an emergency
  stop. The failure is still logged and counted.

Documented limitation: `fail_closed` protects the operations that go through
`enforce.Engine.RecordDecision`. It cannot retroactively protect an operation
whose receipt was written before the remote destination became unreachable.

## 3. Configuration

```yaml
version: 1
evidence:
  enabled: true
  storage_path: /var/lib/watchman/evidence
  remote:
    enabled: true
    delivery_policy: fail_closed
    queue_dir: /var/lib/watchman/evidence-queue
    max_queue_depth: 10000
    max_attempts: 8
    initial_backoff_ms: 250
    max_backoff_ms: 30000
    request_timeout_seconds: 10
    max_request_bytes: 1048576
    drain_timeout_seconds: 10
    publish_checkpoints: true
    checkpoint_interval: 1000
    allow_private_networks: false
    allow_insecure_http: false
    ca_file: /etc/watchman/private-ca.pem
    sinks:
      - name: primary
        type: https
        url: https://evidence.example.com/v1/records
        token_file: /etc/watchman/evidence.token
      - name: archive
        type: object_store
        url: https://s3.example.com/watchman-evidence
        aws_credentials_file: /etc/watchman/aws-evidence.json
        require_ack: false
      - name: siem-hook
        type: webhook
        url: https://hooks.example.com/watchman
        token_file: /etc/watchman/webhook.token
        require_ack: false
```

Validation rules:

- `enabled` requires `evidence.enabled` and a non-empty `queue_dir`.
- `delivery_policy` must be `best_effort` or `fail_closed`.
- Every sink needs a unique name (letters, digits, `.`, `-`, `_`, at most 64
  characters).
- Every sink needs `token_file` or `aws_credentials_file`. Unauthenticated
  delivery is rejected.
- `https` sink URLs require TLS unless `allow_insecure_http` is set.
- `object_store` cannot require a JSON acknowledgement; S3-compatible `PUT`
  responses are recorded as unverified until an independent verifier checks
  the stored object.

Credentials file format:

```json
{
  "access_key_id": "AKIA...",
  "secret_access_key": "...",
  "region": "us-east-1",
  "service": "s3"
}
```

## 4. Receiver contract

Watchman posts a JSON envelope:

```json
{
  "schema_version": 1,
  "kind": "entry",
  "sequence": 42,
  "entry_hash": "sha256:...",
  "receipt_hash": "sha256:...",
  "prev_entry_hash": "sha256:...",
  "receipt_id": "rcp_...",
  "event_id": "evt_...",
  "timestamp": "2026-12-14T10:00:00.000000000Z",
  "entry": { "...": "exact canonical entry" }
}
```

Headers: `Idempotency-Key`, `X-Watchman-Sink`, `X-Watchman-Event`,
`X-Watchman-Record-Digest`, `Authorization: Bearer <token>`.

When acknowledgement is required, respond `2xx` with:

```json
{
  "schema_version": 1,
  "idempotency_key": "<echo>",
  "record_digest": "sha256:<echo of X-Watchman-Record-Digest>",
  "sequence": 42,
  "accepted_at": "2026-12-14T10:00:01Z"
}
```

A receiver should store the envelope unchanged, deduplicate on the idempotency
key, and reply with the echoed fields. Watchman treats any other response as a
delivery failure and retries.

Checkpoint records (`kind: "checkpoint"`) are published every
`checkpoint_interval` entries when `publish_checkpoints` is true. They carry the
same sequence and chain hashes, so a remote archive can detect later local
rewriting.

## 5. Verification workflow

`watchman evidence verify-remote` verifies the local chain, retrieves remote
records, verifies their signatures and hashes, validates remote checkpoint
anchors, and compares both views. It never writes, repairs, or moves any file,
and it never creates queue directories.

```bash
# Offline: compare a local evidence directory with an exported remote archive
watchman evidence verify-remote --evidence-dir /var/lib/watchman/evidence \
  --remote-dir /forensics/remote-export --trusted-public-key receipt.pub --json

# Online: read preserved records from an authenticated HTTPS endpoint
watchman evidence verify-remote --evidence-dir /var/lib/watchman/evidence \
  --remote-endpoint https://evidence.example.com/v1/export \
  --token-file /etc/watchman/verify.token --trusted-public-key receipt.pub

# Reuse a configured sink's URL and token
watchman evidence verify-remote --evidence-dir /var/lib/watchman/evidence \
  --remote-config /etc/watchman/watchman.yaml --sink primary \
  --trusted-public-key receipt.pub --require-checkpoint
```

What the result reports:

| Field | Meaning |
|---|---|
| `local_status` | Phase 5 classification of the local chain (`VALID`, `INVALID`, `INCOMPLETE`, `UNTRUSTED`, `UNSUPPORTED`). |
| `remote_status` | Classification of the remote records on their own. |
| `status` | Worst of the two. A remote record can never upgrade a local `INVALID`. |
| `local_rewrite_detected` | Same sequence, different `entry_hash` or `receipt_hash`. |
| `local_rollback_detected` | Remote evidence holds sequences beyond the local head, so local evidence was truncated. `missing_local` lists them. |
| `missing_remote` | Local sequences the remote never preserved. Reported as `INCOMPLETE`, because preservation is a completeness property. |
| `remote_tampering_detected` | A remote record failed structural or hash validation, or disagrees with the local chain. |
| `remote_signature_invalid` / `remote_untrusted_key` anomalies | The remote receipt signature is broken, or signed by a key outside `--trusted-public-key`. |
| `checkpoints_verified` / `checkpoints_missing` / `checkpoints_invalid` | Remote checkpoint anchors matched against locally signed checkpoints. |
| `remote_available` | `false` when retrieval failed. The result is then `INCOMPLETE`, never `VALID`. |

Signature checks use only `--trusted-public-key` (or `evidence.trusted_public_keys`
and `evidence.public_key_path`). Remote metadata is never trusted on its own.

Limitations:

- `verify-remote` reads an export or a read endpoint. It does not log in to an
  object store, so object-storage archives must be exported first (for example
  `aws s3 sync` into a local directory).
- Remote checkpoint anchors are compared with locally signed checkpoints. A
  deployment that publishes checkpoints but never signs them locally will
  report `checkpoint_unsigned`, not `VALID`.
- The command cannot detect a receiver that accepted records and then discarded
  them, unless the discarded records are absent from the export it reads.

## 6. CLI

```bash
watchman evidence sinks --config /etc/watchman/watchman.yaml
watchman evidence delivery-status --config /etc/watchman/watchman.yaml --json
watchman evidence verify-remote --evidence-dir ./evidence --remote-dir ./remote-export --pub receipt.pub
```

`delivery-status` is offline: it reads the persistent queue only and never
creates or modifies queue directories.

## 7. Operational limits

- Delivery is per sink. One failing sink does not stop the others.
- Under `fail_closed`, the synchronous path waits for retries. Size
  `request_timeout_seconds` and `max_attempts` so the worst case is below the
  caller's own timeout.
- A `2xx` from a webhook or object store is not cryptographic proof. Use an
  `https` sink with `require_ack: true`, or run an independent verifier over the
  remote archive.
- Object-storage compatibility covers authenticated `PUT` of the canonical
  envelope under `evidence/<sequence>-<receipt-hash>.json`. Watchman does not
  configure bucket versioning, object lock, retention, or lifecycle rules, and
  it cannot verify them. Treat such a bucket as ordinary mutable storage unless
  the operator enables and audits those controls independently.
- Delivery-state directories are bounded operational state. `delivered` and
  `failed` records are pruned to the configured queue depth. Pending records
  are never pruned automatically.
- Queue files are delivery state, not evidence. Deleting them loses pending
  delivery attempts, never local evidence.
