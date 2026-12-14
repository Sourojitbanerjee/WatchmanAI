# Known limitations

This list is part of the Stage 6F production-readiness record. Each item states
what Watchman does not do, so operators do not infer guarantees that are not
implemented.

## Evidence and remote persistence

- Remote delivery proves transmission and, with `require_ack`, that the receiver
  parsed the record identity. It does **not** prove storage, retention, or
  immutability. Object-lock, versioning, and legal hold are the receiver's
  responsibility and are not configured or verified by Watchman.
- A local attacker who has the receipt signing key can rewrite the local chain
  consistently. Detection then depends on remote evidence and signed
  checkpoints that the attacker cannot change.
- Deletion of local evidence is detected only when remote evidence or signed
  checkpoints retain the missing sequences.
- `best_effort` delivery can drop records when the queue is full. Drops are
  counted, not silently ignored, but the record is not independently preserved.
- Shutdown drains pending records within `drain_timeout_seconds`. Records still
  undeliverable at the deadline stay in the durable queue and resume on the next
  start; `Close` returns an error in that case.
- Queue files are delivery state, not evidence. Deleting them loses pending
  delivery attempts, never local evidence.

## Telemetry

- Telemetry queues are in memory. A crash or `SIGKILL` can lose queued events.
- Exporter delivery is at-least-once with in-memory retries. There is no durable
  spool and no cross-restart deduplication.
- `emit.otlp` is recognized but rejected by validation; OpenTelemetry export is
  not implemented.
- Metrics are process-local and reset on restart. They are not aggregated
  across instances.
- Label values are bounded, but a sink or exporter name is operator-controlled
  and still appears as a label.

## Enforcement

- Watchman enforces at traffic boundaries it controls. Code that bypasses the
  proxy, MCP mediation, or supervised execution path is not mediated.
- Prompt-injection and DLP detection are pattern- and heuristic-based. They can
  miss novel payloads.
- `enforce: false` downgrades mutable BLOCK decisions to WARN. Safety-floor
  blocks (SSRF metadata, DNS rebinding, parse errors, immutable DLP, approval
  replay/expiry/mismatch) stay denied.
- `fail_closed` evidence policy covers operations routed through
  `enforce.Engine.RecordDecision`. It cannot protect an operation whose evidence
  was already written before the remote sink became unreachable.

## Platform

- POSIX file modes and advisory locks are enforced on Unix. On Windows these are
  no-ops; use NTFS ACLs and do not share the evidence directory between
  processes.
- `js/wasm` compiles but cannot spawn subprocesses and does not enforce file
  modes.
- Linux process isolation depends on kernel features (`prlimit`, process
  groups). Landlock, seccomp, and user namespaces are not applied by Watchman.
- macOS uses process groups and optional Seatbelt profiles; Linux rlimits and
  Landlock do not exist there.

## Deployment

- The Kubernetes manifests are single-replica by design. Two writers on one
  evidence volume are unsafe and the second process fails to acquire the lock.
- The NetworkPolicy assumes CoreDNS labels and IPv4. IPv6 egress is denied by
  default. Hostname-based egress needs CNI FQDN support or explicit CIDRs.
- The init container runs as root to fix volume ownership and secret modes. It
  drops all capabilities except `CHOWN`; this is a deliberate, documented
  privilege.
- Container images are built and smoke-tested only where a Docker daemon is
  available. The Stage 6E/6F environment had no Docker daemon, so the image was
  not built or run here.
- Base images are pinned by tag, not digest, in the repository Dockerfile.
  Release builds should pass digest-pinned `GO_IMAGE` and `RUNTIME_IMAGE`.

## Supply chain and releases

- Keyless signing and GitHub artifact attestations run only in GitHub Actions.
  They were validated statically and locally for checksums, SBOM structure, and
  tamper rejection; the actual GitHub-hosted signing path was not executed.
- Container registry publication, registry digest signing, and multi-arch image
  verification were not run. The release workflow exports an OCI archive only.
- SBOM validation is structural. It is not a full CycloneDX schema validation
  and does not prove dependency safety.
- Verification of a release requires `cosign`, `gh`, and network access to the
  Sigstore trust root and GitHub. Air-gapped verification needs a mirrored trust
  root, which is not documented here.

## Testing

- CI workflows were validated with `actionlint`; they were not executed on
  GitHub-hosted runners in this environment.
- Kubernetes manifests were checked with kubeconform in strict mode; no cluster
  was available for runtime tests.
- Performance numbers from local microbenchmarks are indicative only. They are
  not production capacity guarantees.
