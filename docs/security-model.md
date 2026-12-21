# Watchman Security Model (Phases 1–6)

## Current Scope & Honest Boundaries

Watchman is built across six phases. **Phases 1–5 implement Watchman's strict configuration foundation, detection engine, runtime mediation boundary across MCP/HTTP/CONNECT/WebSocket/A2A, unified enforcement & process supervision layer, and verifiable signed evidence & flight-recorder infrastructure. Phase 6 adds remote evidence, telemetry, deployment, CI security, and release engineering.**

### Enforced Security Controls (Phases 1–2)

1. **Fail-Closed Parsing & Identity**:
   - Strict single-document YAML (`KnownFields(true)`) rejecting unknown keys, trailing docs, and `NaN`/`Inf`.
   - `internal/jsonscan` duplicate-key, case-folded-alias, nesting-depth (`128`), and integer-range validation preventing parser-differential smuggling in signed/state artifacts.
   - `internal/securefile` (`O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`, `os.SameFile` inode binding), `internal/secperm`, and `internal/atomicfile`.
   - **Platform note**: On Windows and `js/wasm`, `fs.FileMode` does not enforce POSIX permission masks or NTFS ACLs and flock is a no-op; operators on non-Unix hosts must enforce OS ACLs externally.

2. **Immutable Core Safety Floor**:
   - Core cloud metadata SSRF destinations (`169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, plus mapped IPv6 `::ffff:169.254.0.0/112`, loopback/link-local/multicast/unspecified), alternate IP encodings (decimal integer, hex, octal, short `inet_aton`, NAT64/6to4/Teredo/IPv4-compat), CRLF sequences, disallowed schemes, immutable core DLP secrets, canary tokens, and core prompt-injection patterns **cannot be exempted or weakened by `ssrf.ip_allowlist`, `exempt_domains`, `mode: permissive`, or `suppress` rules**.
   - **DNS Rebinding Contract**: `Scanner.Scan` / `ScanConnect` capture concrete resolved IPs into `DialScanSnapshot`, and `Scanner.ValidateDialTarget` validates every concrete address immediately before socket connection. Without OS/network-level proxy integration (Phase 3), standalone URL scanning validates DNS answers at scan time; runtime atomic socket-dial pinning requires connecting through Phase 3 proxy hooks (`ValidateDialTarget` inside `net.Dialer.Control`).

3. **Bounded Multi-Layer Decoding & Redaction**:
   - All recursive decoding (`Base64`, `Base32`, `Hex`, URL, HTML entities, Unicode Tags, UTF-16, JSON escapes, quoted-printable, char codes) enforces hard ceilings (`4096` candidates, `8 MiB` byte budget, `16` rounds, `4096`-char reassembly cap). Exceeding budgets on outbound DLP fails closed via `InspectionIncomplete`.
   - Every finding emitted via `internal/finding` redacts matched credential substrings before serialization.

4. **Supply-Chain & Rule Bundle Integrity**:
   - `filescan` refuses uninspectable declared agent-context files rather than reporting clean; `skillscan` scopes code combos to fenced code blocks/scripts and refuses lockfile creation (`LockRefused`) when any referenced path cannot be read cleanly.
   - `signing` uses Ed25519 purpose-bound keys with seed-to-public consistency checks.
   - `rules` refuses unsigned bundles by default, forbids `exempt_domains` in external rule bundles (strict deny-only policy), verifies `min_watchman` and `required_features`, prevents monotonic/format-version rollbacks under flock (`WithFreshnessLock`) + primary/secondary tamper-digest parity, and recovers interrupted bundle swaps cleanly.

5. **Runtime Mediation Boundary (Phase 3)**:
   - **MCP & A2A Mediation**: Strict framing size bounds (`MaxLineSize`), UTF-8/depth/duplicate-key/case-fold validation (`internal/jsonscan`), bidirectional inspection of tool calls, embedded resources, tool results, server notifications, Agent Cards, and tools/list poisoning/drift, plus per-session `RequestTracker` correlation and isolated per-session inventories.
   - **DNS-Rebinding Defense**: `proxy.SafeDialContext` extracts verified IPs from Phase 2 `DialScanSnapshot` and connects directly to pinned IP literals (preserving TLS `ServerName` / HTTP `Host`), while `net.Dialer.Control` re-checks `Scanner.ValidateDialTarget` immediately prior to `connect(2)`. Honest OS limitation: POSIX sockets lack an atomic connect-by-hostname-with-expected-IP syscall, so avoiding post-scan re-resolution via snapshot IP dialing + `Control` validation is Watchman's TOCTOU guarantee.
   - **Secret-Safe Wire & Log Privacy**: HTTP block headers (`X-Watchman-Block-Reason*`) use a strict bounded vocabulary; logs mask `Authorization`, `Cookie`, `Proxy-Authorization`, URL userinfo, sensitive query tokens, and session IDs.
   - **Decision Model & Extension Boundary**: `internal/decision.EnforcementAdapter` separates protocol inspection from Phase 4 enforcement (`REQUIRE_APPROVAL`, `CONTAIN`, `KILL_SWITCH` fail closed unless authorized by an explicit Phase 4 engine/approval).

6. **Phase 4 Enforcement & Isolation Controls**:
   - **Unified Precedence Engine (`internal/enforce`)**: Enforces `KILL_SWITCH > CONTAIN > BLOCK > REQUIRE_APPROVAL > WARN > ALLOW` across HTTP `/fetch`, Forward Proxy, `CONNECT` (including decrypted HTTPS inner requests), WebSocket handshakes and individual frames, MCP stdio/HTTP/SSE/WebSocket, A2A, and supervised subprocesses. Mutable `BLOCK` cannot silently convert to `ALLOW` (`enforce: false` only downgrades non-floor mutable blocks to `WARN`), and safety-floor protections (`Immutable`, SSRF metadata/DNS rebind, MCP parse errors, approval replay/expiry/mismatch) stay denied.
   - **Multi-Scope Kill Switch (`internal/killswitch`)**: Evaluates global (`config`, authenticated `api`, `SIGUSR1` signal, `sentinel_file`), per-agent, and per-session kill switches fail-closed. Proxied destination URLs (`http://host/healthz` or `CONNECT`) never receive endpoint exemptions, and emergency client IP CIDRs never bypass scoped agent/session kills. Active tracked WebSocket relays, CONNECT tunnels, SSE streams, and supervised subprocesses are torn down via shared `ConnRegistry`.
   - **Bounded Runtime Containment (`internal/containment`)**: Isolates unrelated sessions, clamps containment duration to `max_duration_seconds`, auto-expires stale records without losing active ones (`ErrCapacity` when full), prevents cross-transport evasion, and integrates deduplicated adaptive Airlock auto-containment.
   - **Bound Single-Use Approvals (`internal/approval`)**: Generates unique request IDs bound via length-delimited SHA-256 over `(session_id, agent_id, transport, action, target, canonical_args_digest, policy_hash)`. Rejects missing, expired, denied, mismatched, or previously consumed tokens (no replay), keeps operator `confirm_code` values off caller responses, and protects local `state_file` storage with `0600` atomic writes + symlink checks.
   - **Authenticated Admin API (`internal/enforce/admin_api.go`)**: Disabled (`503`) unless a bearer token is configured (`kill_switch.api_token`, `api_token_file`, or `WATCHMAN_KILLSWITCH_API_TOKEN`); protects token comparison with constant-time compare behind a per-IP failed-auth rate limiter (`429`) and strict duplicate-key JSON checks.
   - **Honest Platform Process Isolation (`internal/process`)**: Enforces workspace symlink/root checks (`ValidateWorkspace`), stripped linker/interpreter injection env vars (`SanitizeEnv`), and graceful-to-forced process-tree teardown. Platform specifics are explicitly reported via `watchman sandbox probe`:
     - **Linux**: `Setpgid`, `PR_SET_PDEATHSIG=SIGTERM`, and per-PID `prlimit64` (`RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, optional `RLIMIT_AS`); container/user-namespace/Landlock/seccomp kernel confinement requires external kernel/namespace support and is never faked.
     - **macOS**: `Setpgid` process-group teardown and optional `/usr/bin/sandbox-exec` Seatbelt filesystem profiles; per-PID Linux `prlimit64`/Landlock/seccomp do not exist on macOS.
     - **Windows**: `CREATE_NEW_PROCESS_GROUP` and Win32 Job Objects (`KILL_ON_JOB_CLOSE` + optional `ProcessMemoryLimit`); POSIX rlimits/Seatbelt/Landlock do not exist on Windows.
     - **`js/wasm`**: Subprocess spawning is unsupported (`ErrUnsupported`) while libraries compile cleanly.

7. **Verifiable Evidence & Flight Recorder Controls (Phase 5)**:
   - **Canonical Signed Action Receipts (`internal/receipt`)**: Deterministic schema (`schema_version: 1`) covering `ALLOW`, `WARN`, `BLOCK`, `REQUIRE_APPROVAL`, `CONTAIN`, and `KILL_SWITCH` verdicts and explicit outcomes (`intended`, `allowed`, `blocked`, `approval_required`, `contained`, `kill_switched`, `executed`, `execution_failed`). Uses domain-separated SHA-256 digests (`watchman-receipt-core-v1\x00`), domain-separated Ed25519 signatures (`watchman-receipt-sig-v1\x00`), strict purpose-bound keys (`receipt-signing`), strict JSON decoding via `internal/jsonscan` (rejecting duplicate/folded keys, unsafe integers, and unknown fields), URL credential stripping (`normalize.URLInput` + userinfo removal), and pre/post DLP redaction checks that fail closed (`ErrSecretLeak`) if secret patterns remain.
   - **Tamper-Evident Local Flight Recorder (`internal/flightrecorder`)**: Append-only segmented JSONL (`segments/seg-000001.jsonl`) maintaining monotonic sequence numbers, hash chaining (`GenesisEntryHash` -> `prev_entry_hash` -> `entry_hash` + `prev_receipt_hash` -> `receipt_hash`), signature references, retention manifests (`manifest.json`), and optional signed checkpoints (`checkpoints.jsonl`). Protected with strict `0700`/`0600` POSIX modes on Unix, `securefile` symlink/device rejection, OS `flock` + in-process mutex serialization, and strict corruption detection (refusing silent auto-repair). Configurable `fsync_policy` (`every_entry`, `checkpoint`, `none`) and explicit runtime `fail_policy` (`fail_closed` blocks runtime actions with `evidence_failure`; `warn` logs `evidence_persist_error` while keeping security enforcement blocks authoritative).
   - **Offline Independent Verification & Export (`internal/evidence`)**: Works offline with no Watchman daemon via `watchman evidence verify` and `watchman evidence export`. Classifies evidence strictly as `VALID`, `INVALID`, `INCOMPLETE`, `UNTRUSTED`, or `UNSUPPORTED`, explicitly separating hash-chain integrity (`ChainIntact`) from cryptographic authenticity (`AuthenticityVerified`), and preserves raw secret redaction across `json` and `jsonl` reports.

8. **Phase 6 Integration & Supply Chain**:
   - **Remote Evidence (`internal/evidence/remote`)**: Per-sink persistent queues (`0700`/`0600`), idempotency keys, bounded retries with jitter, ack validation (2xx alone is not proof), SSRF-safe TLS delivery, and a final bounded drain at shutdown. `fail_closed` blocks protected operations when delivery fails, except KILL_SWITCH and CONTAIN, which keep emergency precedence. Remote records cannot upgrade a local INVALID chain, and remote verification never writes local state.
   - **Telemetry (`internal/telemetry`)**: Prometheus text metrics behind an optional bearer token, rejected non-loopback binding without a token, 512-series-per-metric cap with an `other` overflow, fixed label vocabularies, redaction before export, bounded in-memory exporter queues with counted drops, and independent shutdown of metrics and exporters.
   - **Deployment**: Distroless non-root image (uid 65532, read-only rootfs, dropped capabilities), Compose limits, Kubernetes single-replica Deployment, default-deny NetworkPolicy, ClusterIP-only service, and secret copies at `0600`.
   - **CI and release**: SHA-pinned Actions, least-privilege permissions, scheduled fuzzing, govulncheck, gitleaks, reproducible builds, CycloneDX SBOMs, GitHub artifact attestations, keyless cosign bundles, and `scripts/verify-release.sh` with fail-closed strict mode.

8. **Phase 7A–7C Content, Streaming & MCP Intelligence Controls**:
   - **Content inspection (7A)**: Bounded multi-pass decoding is retained; content entropy now tokenizes JSON/assignments and guards UUIDs, digest context and prose (`internal/scanner/content_entropy.go`); adjacent JSON string reassembly is bounded; Bitcoin Bech32 and Base58Check, Ethereum EIP-55 and Solana (format-only, keyword-scoped) address patterns use validators; MCP arguments/results run the same entropy and DLP scanner.
   - **Streaming (7B)**: `internal/httpstream/sse.go` adds a bounded SSE parser and rolling overlap window. Forward-proxy SSE, MCP SSE and WebSocket messages use rolling cross-boundary inspection with event/total/byte/window/time limits. Blocks stop forwarding and record the valid outcome `blocked` with `partial_forwarded` evidence when earlier content was sent. Truncation, oversize, idle timeout and evidence failures fail closed. WARN stays WARN and is not reported as BLOCK.
   - **MCP (7C)**: Tool schema checks (`$ref`/`$schema` external URLs, sensitive property names, malformed/oversized schemas), secret-in-definition detection, persistent canonical-hash baselines with explicit CLI approval, and salted hash-only taint tracking with TTL and session isolation extend existing poisoning, drift, policy and chain checks. No cryptographic server identity is claimed.
   - **Bounds**: entropy input 8 MiB, JSON fragment window 1024 bytes, SSE window `[32,65536]` bytes, event/total/event-count/idle limits in `streaming_inspection`, taint TTL and session/token caps.

9. **Phase 9.2 Security Remediation Defaults**:
   - **MCP HTTP listener hardening**: non-loopback binds require a bearer token file; `Host` must be `localhost`, an IP literal, or an explicit `--allowed-hosts`/`--mcp-allowed-hosts` entry; cross-origin browser requests without configured `allowed-origins` are rejected. Bearer token comparison uses SHA-256 plus constant-time compare.
   - **MCP inspector context**: the HTTP handler and bridge set the upstream target; host-scoped suppressions use the target hostname and apply consistently in SSE cross-event scanning.
   - **Secure defaults**: `evidence.fail_policy` defaults to `fail_closed`; `mcp_input_scanning.enabled` and `mcp_tool_scanning.enabled` default to `true` (explicit `false` respected in YAML). Optional MCP controls print a startup warning when disabled.
   - **Listener exposure warnings**: non-loopback `fetch_proxy.listen` and `forward_proxy.listen` emit validation warnings; protect mediation listeners with firewall/network policy.
   - **Unchanged boundaries**: direct subprocess/unproxied network access and opaque HTTPS via CONNECT without TLS interception are architectural limits, not fixed by code. See `docs/security/phase-9.2-remediation.md`.

### Honest limits

Signing and provenance prove which workflow built which commit and artifact; they
do not prove the source is safe. A checksum proves integrity, not origin. Remote
retention and immutability are receiver responsibilities. See
`docs/threat-model.md`, `docs/known-limitations.md`, and
`docs/production-readiness.md`.
