# Threat model

This is the current Watchman threat model. It states what is enforced, what is
only detected, and what is outside the trust boundary.

## Trust boundary

Watchman sits between an AI agent and its tools/network. It mediates MCP
(stdio, HTTP, SSE, WebSocket), A2A, HTTP fetch, forward proxy, CONNECT,
WebSocket frames, and supervised subprocesses. It does **not** control the agent
process, the operating system kernel, the container runtime, or the remote
systems it forwards to.

Passwords, tokens, and signing keys are read from files with restrictive
permissions. Watchman assumes the host's own access control works. An attacker
with root on the host, or with write access to the signing key, defeats local
evidence guarantees by design; remote evidence reduces, but does not remove,
that impact.

**Explicit boundaries (Phase 16 update):** Watchman cannot mediate raw sockets
opened directly by a child process (`watchman exec`, MCP stdio child) or by any
process that does not route through a Watchman listener. The default
`sandbox.network_mode: inherit` preserves that bypass. Opt-in
`sandbox.network_mode: deny` adds OS-enforced child network denial on macOS
(Seatbelt `(deny network*)`) and Linux (`CLONE_NEWNET`, requires privilege and
fails closed); Windows and other platforms fail closed with `ErrUnsupported`.
Deny mode blocks all child network including loopback, DNS, and the Watchman
proxy; it does not cover unproxied processes outside supervision. Without TLS
interception, CONNECT payloads remain opaque and only destination/port/SNI
metadata is checked; decisions and evidence explicitly label `inspection_scope`
and `payload_inspection` so opaque tunnels are not presented as inspected.
MCP HTTP listeners require a bearer token on non-loopback binds, reject
unapproved `Host` headers (IP literals and `localhost` are allowed; extra names
need `--allowed-hosts`/`--mcp-allowed-hosts`), and reject cross-origin browser
requests unless origins are configured. Evidence failure policy defaults to
`fail_closed`, and MCP input/tool scanning default to enabled; `mcp_tool_policy`,
`mcp_session_binding` and `tool_chain_detection` remain opt-in and print a
startup warning when disabled.

## Threats

| # | Threat | Capability needed | Boundary | Main mitigation | Tests | Residual risk |
|---|--------|------------------|----------|-----------------|-------|---------------|
| 1 | Malicious AI agent | Control of agent tool calls | MCP/A2A/HTTP boundary | Scanners, allowlist, approval, containment, kill switch | `internal/enforce`, `internal/mcp`, `internal/proxy` tests | Agent can use allowed tools within policy; semantic misuse is not detected |
| 2 | Prompt injection in external content | Supply content the agent reads | Response inspection | Response scanning, strip/warn/block policy, immutable core patterns | `internal/scanner`, `internal/proxy` tests | Novel wording can evade pattern matching; no model-level guarantee |
| 3 | Malicious MCP server | Serve MCP responses or tool lists | MCP transport | Strict framing, tool poisoning/drift checks, result inspection, signature-free inventory per session | `internal/mcp` tests, `FuzzInspectMCPAndA2A` | Server can withhold data; detection is best-effort heuristics |
| 4 | Compromised upstream HTTP endpoint | Control a destination server | Proxy / fetch | Response scanning, size limits, TLS verification, explicit CONNECT `inspection_scope` labels, fail-closed TLS handshake/validation evidence | `internal/proxy`, `internal/httpstream` tests; Phase 16 adversarial tests | Encrypted malicious content passes uninspected when TLS interception is off or domain is in `passthrough_domains`; labels mark this, but R-02 remains an owner decision |
| 5 | DNS rebinding attacker | Control DNS for a permitted host | Dial boundary | Resolve-then-pin IP dial, `Control` re-check, private IP refusal | `internal/scanner`, `internal/proxy` tests | Non-proxy direct use of the scanner lacks atomic pinning |
| 6 | Malformed WebSocket peer | Send arbitrary frames | WS relay | Frame size/UTF-8/JSON checks, kill switch teardown | `internal/wsutil`, `FuzzFragmentProcess` | Resource use bounded by configured limits only |
| 7 | Malicious telemetry endpoint | Receive exported events | Exporter HTTP | Auth headers from files, redaction before export, bounded queues, timeouts | `internal/telemetry` tests | Endpoint sees events it is sent; TLS trust is system trust |
| 8 | Malicious remote evidence endpoint | Receive evidence POSTs | Remote sink | TLS, ack echoes, idempotency, bounded retries, queue integrity checks | `internal/evidence/remote` tests | Receiver can accept then delete; Watchman cannot prove retention |
| 9 | Local unprivileged attacker | Same-host user without write access to Watchman storage | Host FS / API | 0700/0600 modes, symlink refusal, admin API token, metrics token | `internal/flightrecorder`, `internal/securefile`, `internal/telemetry` tests | Same-user access can read evidence if modes are relaxed by the operator |
| 10 | Attacker with write access to app storage | Modify evidence or queue files | Local storage | Hash chain, signatures, chain revalidation, strict queue parsing | `internal/evidence`, `FuzzVerifyBytes`, `FuzzParseRecordsAndCompare` | Deletion is detected only against remote checkpoints; a full local rewrite with the signing key is indistinguishable |
| 11 | Compromised container environment | Code execution in the container | Container runtime | Non-root, read-only rootfs, dropped caps, no service-account token | Deployment manifests, `scripts/check-deployment-security.sh` | Kernel/container escape is outside scope |
| 12 | Compromised CI dependency or Action | Modify a workflow dependency | CI | SHA-pinned actions, least-privilege permissions, govulncheck, gitleaks | `docs/ci-security.md`, workflow review | A compromised pinned commit is still trusted until changed |
| 13 | Compromised artifact distribution | Replace release files | Distribution channel | Checksums, keyless signature over checksums, provenance attestations, `verify-release.sh --strict` | Local tamper and strict tests; GitHub attestations not run locally | A user who skips verification is unprotected |
| 14 | Malicious or malformed configuration | Supply config file | Startup validation | Strict YAML, unknown-field rejection, range checks, secret file permissions | `internal/config` tests, `FuzzConfigLoad` | A valid but permissive policy is the operator's choice |
| 15 | Resource-exhaustion attacker | Send large or many requests | All transports | Body/frame limits, queue caps, series caps, timeouts, rate limits, retention/storage ceilings | Unit tests, fuzz targets | Limits are configuration-dependent; misconfiguration weakens them |
| 16 | Child process or unproxied process using direct network access | Run a process on the host | OS socket boundary; opt-in `sandbox.network_mode: deny` | Process supervision, kill switch, containment, OS limits, Seatbelt `(deny network*)` / Linux `CLONE_NEWNET`, external firewall/container egress policy | `internal/process` `TestPhase16DirectChildNetworkBypassAndDenyMode`; docs | Default `inherit` still bypasses mediation; `deny` blocks all child network including proxy and is unavailable on Windows/other Unix (fails closed); unproxied host processes remain outside boundary |

## Threat-by-threat notes

**1. Malicious AI agent.** Enforcement applies to the transport boundary, not to
the model's intent. An agent can call any tool the policy permits. Approval
bindings are single-use and bound to session, agent, transport, action, target,
argument digest, and policy hash. Containment and kill switch act on sessions,
agents, and connections.

**2. Prompt injection.** Response scanning runs on proxied responses and
inspected tool results. Blocking, stripping, warning, and approval actions are
configurable. Core patterns cannot be exempted; novel payloads can evade them.
Do not describe this as complete prompt-injection protection.

**3. Malicious MCP server.** Watchman validates framing and inspects tool
descriptions, results, and notifications. It cannot force a server to return
complete data.

**4. Compromised upstream.** TLS verification is always on; there is no
skip-verify switch. Content inspection is pattern-based.

**5. DNS rebinding.** Resolved addresses are checked and pinned for dialing in
the proxy path. Cloud metadata and link-local addresses are always refused.
Private networks need explicit authorization. MCP HTTP listeners also reject
non-listener `Host` headers and unconfigured cross-origin browser requests.

**6. Malformed WebSocket peer.** Frame size, UTF-8, and JSON structure are
checked. Connection teardown happens through the shared connection registry.

**7. Telemetry endpoint.** Events are redacted before they enter a queue.
Exporter failures are counted and dropped events are counted; neither changes an
enforcement verdict.

**8. Remote evidence endpoint.** Delivery policy `fail_closed` blocks protected
operations (except emergency controls) when delivery fails. Acknowledgement
proves parsing, not retention.

**9. Local unprivileged attacker.** File modes are enforced on Unix. On Windows
and WASM, POSIX modes are not enforced; use OS ACLs.

**10. Storage write attacker.** Any edit breaks the hash chain or a signature.
Rollback is detected only with remote evidence. A local attacker with the
signing key can forge a consistent local chain; remote records and signed
checkpoints are the counterweight.

**11. Container compromise.** The container runs as uid 65532 with a read-only
root filesystem, no added capabilities, and no service-account token. Only the
evidence and queue volumes are writable.

**12. CI compromise.** Actions are pinned by commit SHA and release jobs have
separate permissions. A malicious commit inside a pinned action would still run
until the pin is reviewed.

**13. Artifact distribution.** Verification is independent of the download
channel only if the user compares against the signed checksums and attestations.

**14. Configuration.** Strict parsing rejects unknown keys. Validation rejects
unsafe combinations such as non-loopback metrics without a token.

**15. Resource exhaustion.** Every queue, body, frame, series count, retention
window, and storage budget has a configured bound. The bound is only as strong
as the configuration.

**16. Direct child or unproxied network use.** Watchman cannot inspect a socket
opened by a child process or an unproxied application. Under default
`sandbox.network_mode: inherit`, supervision, kill switch, containment and OS
limits still apply to tracked children, but egress policy does not. Setting
`sandbox.network_mode: deny` enforces child network denial with macOS Seatbelt
`(deny network*)` or Linux `CLONE_NEWNET` (requires privilege; fails closed),
but blocks all child network including the Watchman proxy; Windows and other
platforms fail closed rather than silently falling back to inherit. Force
untrusted traffic through Watchman with host firewall rules, container egress
policy, or namespace isolation, and do not claim mediation for unconverted
traffic.

## Out of scope

- Kernel, hypervisor, or container escape.
- Physical access.
- A compromised Go toolchain or signing infrastructure.
- Model alignment and correct agent behaviour.
- Receiver-side retention and immutability.
