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
- **Direct subprocess and unproxied network bypass:** a child process started by
  `watchman exec` or an MCP stdio proxy, and any application that does not route
  through Watchman, can open sockets directly. Watchman has no kernel driver,
  network namespace or firewall hook. Process supervision, kill switch,
  containment and OS limits still apply to tracked children, but SSRF, DNS
  pinning, DLP, prompt-injection, policy and approval controls do not cover
  their direct sockets. For untrusted children, deploy OS network isolation
  (network namespace/container egress policy or host firewall) that allows
  egress only through Watchman.
- **Opaque CONNECT/HTTPS without TLS interception:** with the default
  `tls_interception.enabled: false`, CONNECT tunnels expose only destination,
  port and (when enabled) SNI metadata. Payload is not inspected for DLP or
  prompt injection. Enable TLS interception with a locally trusted CA for
  payload inspection, or terminate TLS at a trusted egress gateway.
- **Local MCP listener access:** a loopback MCP HTTP listener started without a
  bearer token accepts requests from local processes. Non-loopback binds now
  require a token file. The listener rejects `Host` headers that are not
  `localhost`, an IP literal or an explicit allowed host, and rejects
  cross-origin browser requests unless `--allowed-origins` is configured.
- **Evidence failure policy:** the built-in default is now
  `evidence.fail_policy: fail_closed`. Setting it to `warn` explicitly keeps
  enforcement decisions authoritative when evidence storage fails; that choice
  weakens audit durability.
- **Optional MCP controls:** `mcp_input_scanning` and `mcp_tool_scanning`
  default to enabled. `mcp_tool_policy`, `mcp_session_binding` and
  `tool_chain_detection` stay opt-in and the MCP runtime prints a startup
  warning when they are disabled.
- **Non-loopback listener warnings:** `fetch_proxy.listen` and
  `forward_proxy.listen` on a non-loopback address emit a validation warning,
  not an error, because container/Kubernetes deployments bind `0.0.0.0` inside
  a protected pod network. Mediation listeners have no client authentication;
  protect them with firewall rules or NetworkPolicy.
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

## Phase 7A–7C limits

- Streaming inspection cannot retract content that was already forwarded. A block
  after the first clean event is a partial-forward block, reported with the valid
  receipt outcome `blocked`, decision metadata `partial_forwarded`, and a signed
  receipt `reason` marker `[watchman_stream: partial_forwarded=true]`. The signed
  receipt schema has no metadata map and no dedicated partial-block outcome.
- Cancellation and WebSocket termination receipts use the valid outcome
  `execution_failed` with `stream_cancelled` (and `stream_timeout` where
  applicable) plus `partial_forwarded`, persisted in decision metadata and in the
  signed receipt `reason` marker.
- Cross-event and cross-message detection has a fixed horizon of
  `streaming_inspection.window_bytes` (default 512 bytes). A payload split over a
  longer distance is not reassembled. Memory per stream is O(window) plus one
  event.
- HTTP SSE streaming applies to forward-proxy responses (including decrypted TLS
  interception). The `/fetch` JSON endpoint still buffers the whole response and
  remains bounded by `fetch_proxy.max_response_mb` and
  `response_scanning.max_scan_bytes`.
- `streaming_inspection.action: strip` is treated as block for streams because
  boundary-spanning matches cannot be safely spliced.
- Content entropy and taint analysis can produce false positives. UUIDs, hash
  digests near digest keywords, and prose are filtered, but operators should use
  `warn` action or exclusions for known benign high-entropy tokens.
- BTC Bech32 and Base58Check addresses are validated. Ethereum addresses validate mixed-case EIP-55 checksums; uniform-case addresses are accepted by EIP-55 convention. Solana addresses have no checksum and use 32-byte Base58 format validation, keyword-scoped by default.
- Persistent tool baselines identify tools by operator-supplied target string and
  canonical SHA-256 hashes. This is not cryptographic server identity and does not
  verify a remote server certificate or binary provenance automatically.
- Taint flow matches exact secret-like tokens by salted hash. Re-encoded secrets
  rely on the scanner's decode pass, not on taint matching. Taint coverage is
  bounded by history size, token length and TTL.
- MCP tool-call inspection still uses complete JSON-RPC frames except SSE rolling
  inspection; partial JSON before frame completion is rejected as malformed.

## Testing

- CI workflows were validated with `actionlint`; they were not executed on
  GitHub-hosted runners in this environment.
- Kubernetes manifests were checked with kubeconform in strict mode; no cluster
  was available for runtime tests.
- Performance numbers from local microbenchmarks are indicative only. They are
  not production capacity guarantees.
- Stage 7A–7C validation is local only (unit, race, fuzz smoke, benchmarks and
  cross-builds). GitHub Actions and live deployment environments were not run
  for this stage in this workspace.

## Cryptocurrency address detection (Stage 7A follow-up)

- Solana addresses have no checksum. Validation checks Base58 decoding to exactly 32 bytes, and the default pattern requires nearby keywords to limit false positives; remove `keywords` in a custom rule to match context-free.
- EIP-55 mixed-case Ethereum addresses require an exact Keccak-256 checksum; uniform-case addresses are accepted without checksum verification per EIP-55 convention.
- Address detection does not provide address-substitution comparison or allowlisting; matches are redacted and reported through the standard DLP finding path.
