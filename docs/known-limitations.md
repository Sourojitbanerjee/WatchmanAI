# Known limitations

This page lists the current known limitations of Watchman. Each item states what
Watchman does not do, so operators do not infer guarantees that are not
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
- **Direct subprocess and unproxied network bypass (R-01):** with the default
  `sandbox.network_mode: inherit`, a child process started by `watchman exec` or
  an MCP stdio proxy, and any application that does not route through Watchman,
  can open sockets directly. Process supervision, kill switch, containment and
  OS limits still apply to tracked children, but SSRF, DNS pinning, DLP,
  prompt-injection, policy and approval controls do not cover their direct
  sockets. Setting `sandbox.enabled: true` and `sandbox.network_mode: deny`
  enforces OS-level child network denial: macOS Seatbelt `(deny network*)`
  blocks TCP, UDP, DNS and loopback; Linux uses `CLONE_NEWNET` and fails closed
  unless the caller has `CAP_SYS_ADMIN`/root. Windows, other Unix variants and
  WebAssembly fail closed with `ErrUnsupported` instead of silently inheriting.
  Deny mode blocks **all** child network access, including the Watchman proxy,
  so a child that must reach Watchman cannot use deny mode directly. Deny mode
  does not cover unproxied host processes outside supervision; use host firewall,
  container egress policy, or namespace isolation for those. R-01 remains an
  owner decision; see `docs/phase16-security-remediation-report.md`.
- **Opaque CONNECT/HTTPS without TLS interception (R-02):** with the default
  `tls_interception.enabled: false`, CONNECT tunnels expose only destination,
  port and (when enabled) SNI metadata. Payload is not inspected for DLP or
  prompt injection. Tunnel decisions and durable evidence now label
  `inspection_scope` (`opaque_connect`, `opaque_passthrough`, or
  `tls_intercept`) and `payload_inspection` (`unavailable` or
  `available_after_tls_handshake`), and the 200 response carries
  `X-Watchman-Inspection-Scope`. These labels prevent policy/evidence from
  implying payload inspection; they do not inspect the payload. Enable TLS
  interception with a locally trusted CA, or terminate TLS at a trusted egress
  gateway. `passthrough_domains` remain opaque even when interception is on.
  If interception is enabled but no CA cache is available, CONNECT fails closed;
  handshake and upstream certificate validation failures produce blocked
  `tls_handshake_failed` / `tls_validation_failed` evidence. R-02 remains an
  owner decision.
- **MCP upstream private-address policy (L-06):** the default MCP transport
  dialer allows private/loopback addresses so operators can configure local or
  private MCP servers, while the non-overridable metadata/link-local/multicast/
  unspecified/zone floor remains blocked. Operators who do not intend private
  MCP upstreams must enforce that restriction at the network layer or scan the
  upstream before starting the listener. This is a documented Low residual risk;
  see `docs/security/phase-9.2-remediation.md`.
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

- POSIX file modes and ownership checks are enforced on Unix. On Windows these
  checks are no-ops, and the lifetime non-blocking `LockFileEx` writer lock is
  compiled but not runtime-validated; use NTFS ACLs and do not share the
  evidence directory between processes. Other non-Unix platforms without
  advisory file locking rely on the in-process owner registry only.
- `js/wasm` compiles but cannot spawn subprocesses and does not enforce file
  modes.
- Linux process isolation depends on kernel features (`prlimit`, process
  groups). `sandbox.network_mode: deny` uses `CLONE_NEWNET` when the process can
  create network namespaces (normally `CAP_SYS_ADMIN`/root; unprivileged user
  namespaces are not combined automatically); otherwise launch fails closed.
  Landlock, seccomp, and user namespaces are not applied by Watchman.
- macOS uses process groups and optional Seatbelt profiles;
  `sandbox.network_mode: deny` adds `(deny network*)` and fails closed if
  `sandbox-exec` is unavailable. Linux rlimits and Landlock do not exist there.
- Windows uses Job Objects and `network_mode: deny` is unsupported (fails closed
  with `ErrUnsupported`); use host firewall or container egress policy. Job
  Object and graceful child-signal paths are compiled but not runtime-validated.
- Phase 16 tests cover the Linux/macOS/other platform paths at compile and
  unit/race level where available, but Windows-specific process/ACL behavior
  (T-14) has not been executed on a native Windows runner and remains open.

## Deployment

- The Kubernetes manifests are single-replica by design. Two writers on one
  evidence volume are unsafe and the second process fails to acquire the lock.
- The NetworkPolicy assumes CoreDNS labels and IPv4. IPv6 egress is denied by
  default. Hostname-based egress needs CNI FQDN support or explicit CIDRs.
- The init container runs as root to fix volume ownership and secret modes. It
  drops all capabilities except `CHOWN`; this is a deliberate, documented
  privilege.
- Container images, Compose, and a single-node kind cluster were runtime-validated
  in Phase 17 on Linux arm64 hosts. Linux amd64 container runtime, multi-node
  clusters, other CNI/storage combinations, and production deployment remain
  unverified; see [Platform support](platform-support.md) and the
  [Phase 17 deployment validation report](phase17-deployment-validation-report.md).
- The Dockerfile default `GO_IMAGE` and `RUNTIME_IMAGE` are pinned by
  multi-architecture index digest, and the Kubernetes init container is
  digest-pinned. The Kubernetes deployment image reference remains a release
  placeholder (`watchman:0.0.0-dev`) until the owner approves a release digest.
- Container images are not claimed to be bit-for-bit reproducible.

## Test coverage status (Phase 16)

- T-06, T-08, T-09, and T-13 now have Phase 16 regression tests under
  `-race` in the Go test suite (concurrent MCP hot reload, kill switch during
  active SSE/WebSocket/CONNECT/MCP HTTP streams, real symlink-swap races for
  config/securefile/evidence verification, and per-transport MCP metadata SSRF
  floor checks). These test results are local evidence, not an independent
  audit.
- T-08 is covered for proxy SSE, WebSocket, CONNECT, and MCP HTTP SSE; MCP SSE
  cancellation now records `stream_cancelled` and `partial_forwarded` evidence.
  The signed receipt schema now has structured `evidence_metadata` for evidence
  finalization, but streaming/inspection markers still appear
  in decision metadata and the signed receipt reason marker.
- T-14 remains **open**: Windows compilation is checked, but Windows runtime
  process, ACL, symlink, and network behavior has not been tested on a native
  Windows runner.
- Cross-platform runtime coverage was still limited to the local host in
  Phase 16; no native Linux network-namespace runtime, Docker daemon, or
  Kubernetes cluster test was run in Phase 16. Later stages added Phase 17
  Docker/Compose/kind validation on Linux arm64 and Stage 19 platform runtime
  checks; see [Platform support](platform-support.md).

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
  receipt schema has no dedicated partial-block outcome; streaming markers stay in
  the signed `reason` text while schema v2 `evidence_metadata` is reserved for
  structured finalization metadata.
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
