# Watchman Security Model (Phases 1–4)

## Current Scope & Honest Boundaries

Watchman is built across six phases. **Phases 1–4 implement Watchman's strict configuration foundation, detection engine, runtime mediation boundary across MCP/HTTP/CONNECT/WebSocket/A2A, and unified enforcement & process supervision layer.**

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

### Explicitly Deferred to Phases 5–6
- Signed flight-recorder receipts, hash-chained audit logs, `watchman-verifier`, Prometheus metrics, SIEM emitters (**Phase 5**)
- Production deployment manifests, fuzz-CI matrices, release signing automation (**Phase 6**)
