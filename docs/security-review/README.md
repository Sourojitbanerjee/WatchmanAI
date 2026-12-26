# Independent Security Review Readiness Package

**Status: Prepared for external review. No independent security assessment has
been performed yet.**

This package gives an external security reviewer the information needed to
scope and start an assessment of Watchman. It summarizes existing architecture,
threat model, attack surface, assumptions, trust boundaries, controls, source
entry points, tests, remediation history, and open risks.

**Important:** All security reports, tests, red-team reports, and phase reports
in this repository are project-authored internal work. Reports that used the
word "independent" in their title were written inside the project. The Phase
8.10 assessment report was retitled on 2026-12-22 to remove that wording. None
of these documents is evidence of an independent third-party audit or
certification. This package does not claim compliance with any framework and
does not claim that an audit has already happened.

- Preparation date: 2026-12-22.
- Repository: `Sourojitbanerjee/WatchmanAI`.
- Current branch: `main`.
- Current commit at preparation: `f5469ea` plus uncommitted Phase 9 through
  Phase 13 changes in the working tree.
- Release status: no version tag exists yet.
- Review state: scoping package ready. A frozen commit and owner decisions on
  unresolved risks are needed before a formal assessment starts.

## Review-readiness summary

| Item | Status | Note |
|---|---|---|
| Architecture overview | Ready | Section 1 and [architecture](../architecture.md). |
| Threat model | Ready | Section 2 and [threat model](../threat-model.md). |
| Attack-surface inventory | Ready | Section 3, from the 27-path egress registry. |
| Security assumptions | Ready | Section 4. |
| Trust boundaries | Ready | Section 5. |
| Network mediation model | Ready | Section 6. |
| Policy enforcement model | Ready | Section 7. |
| Evidence integrity design | Ready | Section 8. |
| Known limitations | Ready | Section 9 and [known limitations](../known-limitations.md). |
| Source-code entry points | Ready | Section 10. |
| Security test inventory | Ready with gaps | Section 11. Some test and environment gaps remain. |
| Remediation history | Ready | Section 12. |
| Unresolved findings | Open | Section 13. Two High architectural risks need owner acceptance or architectural work. |
| Independent assessment | **Not performed** | This package prepares for one. |
| Formal certification or compliance | **Not claimed** | See [security control mapping](../security-control-mapping.md). |

### Conditions before a formal external review

1. **Freeze a reviewed commit.** The working tree contains uncommitted changes.
   Record the exact commit for review. Do not assess a moving tree.
2. **Record owner decisions on R-01 and R-02.** Phase 9.4 requires explicit
   project-owner acceptance of the High architectural risks, or release blocking
   and architectural work. No formal acceptance is recorded yet.
3. **Prepare a runtime environment.** Live Docker/Compose, Kubernetes
   NetworkPolicy and storage, Windows runtime, remote evidence sink, and
   GitHub-hosted release signing were not executed in the authoring environment.
4. **Enable a private reporting channel.** `SECURITY.md` points to GitHub private
   vulnerability reporting. The project owner must enable it and confirm that
   the form works.
5. **Provide an independent assessor.** All evidence in this package is
   internal. The assessor must be independent of the project.

## 1. Architecture overview

Watchman is a local user-space security boundary for AI-agent traffic. Agents
send selected traffic through Watchman listeners, and Watchman inspects,
decides, enforces, records, and forwards or blocks it. Watchman is not a kernel
driver, firewall, container runtime, or model-level guard.

### Main components

| Component | Location | Role |
|---|---|---|
| CLI entrypoint | `cmd/watchman/main.go`, `internal/cli/root.go`, `internal/cli/runtime/` | Commands, listeners, runtime lifecycle, admin client, approvals, kill switch, containment, exec. |
| Configuration | `internal/config/` | Strict YAML load, defaults, validation, canonical policy hash, policy integrity. |
| Detection engine | `internal/scanner/`, `internal/normalize/`, `internal/destination/`, `internal/seedprotect/` | URL/SSRF pipeline, DNS validation hooks, DLP, prompt injection, decoding, entropy, seed phrases. |
| Network layer | `internal/network/`, `internal/proxy/dialer.go` | Address classification, secure resolver, pinned dialer, dial-time policy check. |
| HTTP/proxy mediation | `internal/proxy/`, `internal/protocol/`, `internal/httpstream/`, `internal/wsutil/` | `/fetch`, forward proxy, CONNECT, TLS interception, SSE, WebSocket, framing checks, redirect checks. |
| MCP/A2A mediation | `internal/mcp/`, `internal/mcp/transport/`, `internal/mcp/tools/`, `internal/mcp/policy/`, `internal/mcp/chains/` | JSON-RPC framing, stdio/HTTP/SSE/WS transport proxies, tool inspection, policy, drift, chains, A2A cards. |
| Decision and enforcement | `internal/decision/`, `internal/enforce/` | Verdict model, precedence, admin API, policy reload, evidence integration. |
| Approvals and containment | `internal/approval/`, `internal/containment/`, `internal/killswitch/` | Single-use approvals, session/agent containment, global and scoped kill switches, connection registry, airlock. |
| Evidence | `internal/receipt/`, `internal/signing/`, `internal/flightrecorder/`, `internal/evidence/` | Signed receipts, hash-chained storage, verification, export, remote delivery, remote comparison. |
| Process supervision | `internal/process/` | Supervised subprocesses, workspace checks, environment sanitization, OS limits, platform backends. |
| Content and supply chain | `internal/filescan/`, `internal/skillscan/`, `internal/rules/`, `internal/shield/`, `internal/media/` | Hidden Unicode scan, skill scan and lock files, signed rule bundles, HTML sanitization, media stripping. |
| Telemetry | `internal/telemetry/`, `internal/audit/`, `internal/redact/` | Metrics, event exporters, audit logging, secret redaction. |
| Egress path registry | `internal/egress/registry.go`, `internal/egress/callsites.go` | Inventory of 27 network and process paths, enforcement classification, call-site drift checks. |
| Deployment | `Dockerfile`, `compose.yaml`, `deploy/`, `scripts/` | Container, Compose, Kubernetes manifests, validation scripts, release scripts. |

See [Architecture](../architecture.md), [Security model](../security-model.md),
and [Phase 8 architecture](../security/phase-8-architecture.md).

### High-level data flow

```text
Agent / tool / MCP client
        |
        v
Watchman listener or proxy
  /fetch | forward | CONNECT | WS | MCP stdio/HTTP/SSE/WS | A2A
        |
        v
Framing checks -> detection -> policy -> approval/kill switch/containment
        |
        +--> BLOCK / WARN / ALLOW / REQUIRE_APPROVAL
        |
        v
Pinned outbound dial or supervised subprocess
        |
        v
Untrusted upstream destination / MCP server / tool
        |
        v
Response inspection, redaction, streaming checks
        |
        v
Agent
        |
        +--> Signed receipt -> hash-chained local evidence
                               -> optional remote delivery queue
```

## 2. Threat model

The project threat model is in [docs/threat-model.md](../threat-model.md). It
defines 16 threats and states what is enforced, what is only detected, and what
is outside the trust boundary.

### Assets

- Host resources, local network, and cloud metadata endpoints.
- Credentials, tokens, secrets, canary values, and seed phrases.
- Agent tool calls, MCP and A2A messages, and HTTP/WebSocket content.
- Policy configuration, approval state, kill-switch state, and containment state.
- Evidence chain, signatures, checkpoints, and remote copies.
- Availability of Watchman and mediated services.

### Assumed attackers and failure conditions

- Attacker controls agent prompts, tool arguments, URLs, MCP/A2A messages, or
  tool definitions.
- Attacker controls remote HTTP servers, MCP servers, DNS answers, or tool
  responses, including prompt injection, tool poisoning, redirects, and
  rebinding attempts.
- Local non-root user may try to tamper with config, token, or evidence files
  through permissions, symlinks, or replacement races.
- Malformed or hostile input may target parsers, framing, stream boundaries, or
  resource limits.
- Operator misconfiguration is possible: permissive policies, weak listener
  exposure, missing TLS interception, or missing host network isolation.
- A local attacker with root, write access to signing keys, or control of the
  host OS defeats local guarantees by design.

### Main threats and primary controls

| Threat | Primary controls | Honest boundary |
|---|---|---|
| Malicious AI agent | Tool policy, approvals, containment, kill switch, network policy | Agent can use allowed tools within policy; semantic misuse is not detected. |
| Prompt injection in external content | Response scanning, hidden Unicode detection, MCP result scanning, immutable core patterns | Pattern-based; novel payloads can pass; only mediated paths are covered. |
| Malicious MCP server | JSON-RPC framing, tool poisoning/drift checks, response scan, per-session inventory | Server can withhold data; no cryptographic server identity. |
| Compromised upstream HTTP endpoint | Response scanning, size limits, TLS verification | Encrypted CONNECT payloads are opaque without interception. |
| DNS rebinding | Resolve-then-pin dial, dial-time recheck, private/metadata refusal | Direct sockets from unproxied processes bypass this. |
| Malformed WebSocket peer | Frame size, UTF-8/JSON checks, fragment bounds, connection teardown | Binary frames allowed by config are not content-inspected. |
| Malicious telemetry endpoint | Authenticated endpoint, redaction before export, bounded queue, timeout | Endpoint sees exported events; TLS trust depends on host trust store. |
| Malicious remote evidence endpoint | TLS, acknowledgement, idempotency, bounded retries, queue integrity | Receiver can accept and then delete; Watchman cannot prove retention. |
| Local unprivileged attacker | File modes, symlink checks, token auth, metrics auth | Same-user access can read evidence if operator relaxes modes. |
| Storage write attacker | Hash chain, signatures, revalidation, strict queue parsing | Local rewrite with the signing key is indistinguishable; remote checkpoints are the counterweight. |
| Compromised container | Non-root uid, read-only rootfs, dropped capabilities, no service-account token | Kernel or container escape is outside scope. |
| Compromised CI dependency | SHA-pinned Actions, least privilege, govulncheck, gitleaks | A compromised pinned commit remains trusted until reviewed. |
| Compromised artifact distribution | Checksums, keyless signature, provenance attestations, verification script | A user who skips verification is unprotected; GitHub-hosted signing was not run here. |
| Malicious or malformed configuration | Strict YAML, unknown-field rejection, bounds, secret permission checks | A valid but permissive policy is the operator's choice. |
| Resource exhaustion | Body, frame, queue, stream, series, connection, and storage limits | Limits are configuration-dependent. |
| Direct child or unproxied process | Process supervision, kill switch, containment, deployment network isolation | Direct sockets bypass network inspection. This is a High residual risk (R-01). |

Out of scope: kernel or hypervisor escape, physical access, compromised Go
toolchain or signing infrastructure, model alignment, correct agent behavior,
and receiver-side immutable storage.

## 3. Attack-surface inventory

### Inbound listeners and operator surfaces

| Surface | Entry point | Default exposure | Notes |
|---|---|---|---|
| Fetch endpoint | `fetch_proxy.listen` | Loopback `127.0.0.1:8888` | No client authentication by design. Protect non-loopback binds. |
| Forward HTTP/CONNECT proxy | `forward_proxy.enabled`, `listen` | Disabled | Enable explicitly. Non-loopback emits a warning. |
| WebSocket proxy | `websocket_proxy.enabled` | Disabled | Binary frames blocked by default. |
| TLS interception | `tls_interception.enabled` | Disabled | Needs local CA trust; passthrough domains remain opaque. |
| MCP HTTP listener | `--mcp-listen` / `watchman mcp proxy --listen` | Off unless started | Non-loopback binds require a bearer token file; Host/Origin checks apply. |
| MCP stdio proxy | `watchman mcp proxy -- <command>` | Off unless started | Mediates the stdio pipe only. Child sockets are unmediated. |
| MCP HTTP/SSE/WS bridges | `--upstream`, `watchman mcp proxy` | Off unless started | Upstream URL is validated; private upstream addresses are allowed for MCP. |
| Admin API | `kill_switch.listen`, `--admin-listen` | Disabled unless token configured | Bearer token required; failed-auth rate limit; strict JSON. |
| Metrics | `metrics_listen` | Disabled unless configured | Non-loopback needs `metrics_allow_remote: true` and token file. |
| Telemetry exporters | `emit.*` | Disabled | Webhook, syslog, Splunk, Elastic; OTLP is not implemented. |
| Remote evidence delivery | `evidence.remote.sinks` | Disabled | HTTPS/webhook/object store; queue and retry. |
| Rule bundle loader | `rules.rules_dir`, `watchman rules install` | Local files | Signed bundles, rollback protection, deny-only policy. |
| Supervised subprocess | `watchman exec -- <command>` | Opt-in | Process control only; child network is not mediated. |
| Config, tokens, keys, queue, evidence | Local filesystem | Owner-only modes expected | Permission, symlink, and file-type checks on Unix. |
| Container and Kubernetes | `Dockerfile`, `compose.yaml`, `deploy/kubernetes/` | Deployment choice | Single-replica evidence writer; hardened templates; live runtime not tested here. |
| CI and release pipeline | `.github/workflows/`, `scripts/` | GitHub or local | Pinned Actions, artifact checks, signing in CI; not executed externally here. |

### Egress and path registry

`internal/egress/registry.go` lists 27 paths. The built-in registry is validated
by `internal/egress/enforcement_test.go` and `registry_test.go`. It records:

- **18 FullyEnforced paths:** `proxy.fetch.http`,
  `proxy.forward.http`, `proxy.connect.mitm`, `proxy.sse.stream`,
  `proxy.websocket`, `proxy.http2.https_upstream`,
  `mcp.http.listener.json`, `mcp.http.listener.sse`,
  `mcp.http.bridge.json`, `mcp.http.bridge.sse`, `mcp.ws.bridge`,
  `mcp.stdio.pipe`, `evidence.remote.delivery.https`,
  `evidence.remote.fetch.https`, `telemetry.http.export`,
  `telemetry.syslog.udp`, `telemetry.syslog.tcp`, `telemetry.syslog.tls`.
- **3 PartiallyEnforced paths:** `proxy.connect.opaque` (no payload inspection
  without TLS interception), `dns.resolution` (OS resolver transport is not
  inspected; no per-lookup evidence), and `cli.admin_client.http` (operator
  admin calls are not recorded as decision evidence).
- **3 Unprotected paths:** `process.raw_tcp.direct`,
  `process.raw_udp.direct`, `process.unix_socket.direct` (direct sockets from
  child or local processes).
- **3 Unsupported paths:** `http2.cleartext` (h2c), `http3.quic`, and
  `dns.encrypted_transport` (DoH/DoT as a separate path).

The registry is part of the review scope. An external reviewer should test
untracked call sites, new transports, and code paths that bypass the registry.
`internal/egress/callsites.go` implements a call-site drift check.

## 4. Security assumptions

The security claims depend on these assumptions. If an assumption is false, a
control may fail or apply only partly.

1. **Deployment routes traffic through Watchman.** An agent or process that
   opens a direct socket is not mediated.
2. **The host OS and runtime are trusted.** Kernel, container runtime, and host
   firewall behavior are outside Watchman. Root or host compromise defeats local
   controls.
3. **Config and operator inputs are trusted.** A valid but weak policy
   (permissive allowlists, disabled MCP controls, `enforce: false`, missing
   tokens) is the operator's responsibility. Validation warns but does not
   always block weak choices.
4. **DNS resolvers and `dns.host_overrides` are trusted configuration.** A
   malicious resolver is outside the trust boundary. Pinned dialing limits
   rebinding, not a malicious resolver's answer.
5. **TLS interception requires a trusted local CA.** Without interception,
   CONNECT payloads are opaque. The client must trust the local CA for
   interception to work.
6. **Signing keys are secret and protected.** A local attacker with the receipt
   signing key can rewrite a local chain consistently. Remote checkpoints and
   independent copies reduce, but do not remove, this risk.
7. **Evidence and queue storage have correct ownership and modes.** On Unix,
   Watchman enforces `0700`/`0600`, symlink rejection, and single-writer locking.
   On Windows, POSIX modes are not enforced; use NTFS ACLs and avoid sharing one
   evidence directory.
8. **The admin token is a high-value credential.** Anyone with the token can
   approve, contain, kill, or change control state until rotation.
9. **MCP upstreams may be private.** MCP upstream dialing allows private
   addresses for common local or internal deployments, while keeping the
   metadata floor. A malicious upstream can reach private services available
   from the Watchman host.
10. **Remote evidence receivers may fail or delete data.** Watchman proves
    transmission or acknowledgement, not immutable retention.
11. **Container and Kubernetes runtime behavior must be validated in the target
    environment.** No live cluster or Docker runtime was tested in the authoring
    environment.
12. **Platform differences are real.** Linux, macOS, Windows, and `js/wasm`
    provide different isolation and file-permission guarantees. See
    [Platform support](../platform-support.md).

## 5. Trust boundaries

| Boundary | Trusted side | Untrusted side | Controls at boundary | Failure or bypass |
|---|---|---|---|---|
| Agent to Watchman | Watchman process and policy | Agent, prompts, tool arguments, URLs, MCP messages | Framing validation, scanners, policy, approvals, kill switch, containment | Agent calls a direct socket or unproxied service; agent has valid but overprivileged allowed tools. |
| Watchman to upstream | Watchman policy and dialer | Remote HTTP server, MCP server, tool, DNS, WebSocket peer | Pinned dial, SSRF floor, TLS verification, response scan, size limits | Opaque CONNECT without TLS interception; malicious MCP private upstream; novel content bypass. |
| Agent to local MCP child | Watchman proxy | Child process and its stdio traffic | JSON-RPC framing, request/response inspection, tool policy | Child opens direct TCP/UDP/Unix sockets. |
| Operator to admin API | Operator and admin token | Any client without token | Bearer token, constant-time compare, rate limit, strict JSON | Stolen admin token; localhost listener exposure by design. |
| Local filesystem to Watchman | Owner-controlled files | Other local users or tampering processes | Secure open, symlink rejection, mode checks, atomic writes, flock | Same-user access if modes are relaxed; Windows ACL behavior; root attacker. |
| Watchman to evidence storage | Watchman and signing key | Disk or local attacker with write access | Hash chain, signatures, checkpoints, verification | Full local rewrite with the signing key; deletion detected only with independent copy. |
| Watchman to remote evidence | Watchman sender | Remote receiver and network | TLS, SSRF guard, queue, ack, idempotency, optional fail-closed delivery | Receiver accepts and deletes; availability loss under fail-closed. |
| CI and release | Reviewed source and CI identity | Third-party Actions, dependencies, registries, download channel | SHA pins, least privilege, checksums, SBOM, keyless signing, attestations | Compromised pinned Action until reviewed; user skips verification; hosted signing not run here. |
| Container/Kubernetes | Host runtime and CNI | Container escape, misconfigured network policy | Non-root, read-only root, dropped caps, NetworkPolicy, single replica | Kernel/container escape; CNI misconfiguration; no live cluster test. |

## 6. Network mediation model

### Fetch and HTTP mediation

1. Client sends a request to `/fetch` or the forward proxy.
2. Watchman validates HTTP framing with `internal/protocol`.
3. The URL and destination are scanned: scheme, userinfo, CRLF, allowlist,
   blocklist, SSRF literals, metadata floor, DLP, entropy, DNS resolution, and
   address classification (`internal/scanner`, `internal/destination`,
   `internal/network`).
4. For mediated outbound connections, Watchman uses a resolved-address snapshot
   and `PinnedDialer` (`internal/network/dial.go`,
   `internal/proxy/dialer.go`). The dialer connects to the validated IP literal,
   keeps the original hostname for TLS SNI and HTTP Host, and rechecks the peer
   in the dialer `Control` hook.
5. Request headers and bodies are inspected for DLP, content entropy, and request
   policy. Response content is inspected for prompt injection, DLP, media
   metadata, and Browser Shield transformations. Streaming responses use a
   bounded rolling window.
6. Redirect hops are validated, scanned, authorized, and evidenced before the
   next hop. HTTPS-to-HTTP downgrade and unsafe redirect targets are blocked.
7. A verdict is applied through `internal/enforce`. Allowed traffic is sent to
   the upstream; blocked traffic returns a structured reason and headers.
8. A signed receipt and flight-recorder entry are written. Depending on the
   evidence fail policy, persistence failure blocks the operation or records a
   warning.

### CONNECT and TLS behavior

- **Opaque CONNECT (default):** Destination host, port, SNI (when enabled), DNS
  pinning, SSRF, limits, and connection teardown are enforced. Encrypted payload
  is not inspected. This is a High residual risk (R-02).
- **TLS interception (`proxy.connect.mitm`):** Watchman decrypts with a local CA
  and runs the HTTP, response, SSE, WebSocket, and evidence pipeline. Upstream
  TLS remains verified. Passthrough domains stay opaque.
- **TLS verification:** Upstream TLS verification is kept on. There is no
  skip-verify switch.

### WebSocket and SSE

- WebSocket frames pass through a bounded inspector and rolling window when
  configured. Binary frames are blocked by default; if explicitly allowed, their
  content is not inspected.
- SSE uses a bounded rolling window (default 512 bytes) across events. A block
  after partial forwarding is recorded as a partial-forward security event.
  Content already forwarded cannot be retracted.

### MCP and A2A

- MCP stdio mediates local pipe JSON-RPC. MCP HTTP listener/bridge mediates
  HTTP JSON and SSE. MCP WebSocket bridge mediates WebSocket JSON-RPC.
- Requests and responses pass through framing checks, input/tool/response
  scanning, tool policy, session binding, chain/taint detection when enabled,
  approvals, containment, kill switch, and evidence.
- HTTP listener checks Host, Origin, and bearer token. Non-loopback binds require
  a token file. MCP upstream URLs are validated; private upstream addresses are
  allowed by design.
- A2A Agent Cards and payloads are scanned when `a2a_scanning` is enabled. It is
  disabled by default.

### Unmediated paths

- Direct TCP/UDP/Unix sockets from `watchman exec`, MCP stdio children, or any
  unproxied process are not mediated.
- `http2.cleartext`, `http3.quic`, and direct DoH/DoT are unsupported as
  separate mediated paths.
- Host firewall, container egress policy, network namespace, or Kubernetes
  NetworkPolicy is required to force untrusted processes through Watchman.

## 7. Policy enforcement model

### Decisions and precedence

`internal/decision` defines the verdicts. `internal/enforce/engine.go` applies
the precedence:

```text
KILL_SWITCH > CONTAIN > BLOCK > REQUIRE_APPROVAL > WARN > ALLOW
```

- **ALLOW:** continue.
- **WARN:** continue and record a warning or finding.
- **BLOCK:** deny the operation. `enforce: false` downgrades only mutable blocks
  to WARN.
- **REQUIRE_APPROVAL:** deny until a matching approval is consumed.
- **CONTAIN:** deny based on session or agent containment tier.
- **KILL_SWITCH:** deny based on global, agent, or session emergency state.

### Immutable safety floor

Core protections cannot be weakened by ordinary overrides (`mode: permissive`,
`suppress`, `exempt_domains`, `ssrf.ip_allowlist`, or `enforce: false`). These
include cloud metadata SSRF targets, dangerous address classes, CRLF and scheme
errors, immutable core DLP, canary tokens, core prompt-injection patterns, and
parse failures with fail-closed settings. Core prompt-injection patterns remain
active on an exempt host. F9.3-01 fixed a bug where `exempt_domains` skipped the
core floor; that regression test remains.

### Approvals

`internal/approval` implements single-use approvals. The binding digest covers
session, agent, transport, action, target, canonical argument digest, and policy
hash. Approvals have a TTL, a maximum pending count, optional `0600` state file,
and are invalidated by policy change when required. Consumption is atomic and
concurrent single-use is tested. Replay, expiry, substitution, and policy
changes are rejected.

### Kill switch and containment

- `internal/killswitch` supports global, agent, and session switches from config,
  authenticated API, signal, or sentinel file. Tracked connections and
  subprocesses are torn down through the connection registry.
- `internal/containment` supports bounded `soft` and `hard` containment for a
  session or agent, with expiry, duration clamping, capacity limits, and
  cross-transport checks. Adaptive enforcement and airlock can add automatic
  containment.
- Emergency controls are not blocked by evidence or telemetry failure.

### Admin API and control plane

`internal/enforce/admin_api.go` serves authenticated control endpoints:
`/api/v1/killswitch`, `/api/v1/killswitch/status`,
`/api/v1/containment`, `/api/v1/containment/contain`,
`/api/v1/containment/release`, `/api/v1/approvals`, and
`/api/v1/approvals/{id}`. It is disabled unless a bearer token is configured.
Token comparison uses SHA-256 plus constant time. Failed auth is rate limited.
Strict JSON parsing rejects duplicate or folded keys.

### MCP tool policy and defaults

- `mcp_input_scanning` and `mcp_tool_scanning` default to enabled.
- `mcp_tool_policy`, `mcp_session_binding`, and `tool_chain_detection` are opt-in
  and print a startup warning when disabled.
- Tool policy rules support tool name, argument pattern, argument key, argument
  type, and allowed values. Shell-normalized matching is applied.
- Persistent tool baselines use canonical SHA-256 hashes keyed by an
  operator-supplied target string. This is not cryptographic server identity.

### Evidence failure policy

`evidence.fail_policy` defaults to `fail_closed`: protected operations fail if
receipts cannot be persisted. Explicit `warn` keeps enforcement authoritative but
weakens audit durability. Emergency kill switch and containment still work under
evidence failure.

## 8. Evidence integrity design

### Receipts and signatures

- `internal/receipt/receipt.go` builds canonical JSON receipts with
  `schema_version: 2` (legacy `schema_version: 1` remains verifiable with v1 domain prefixes).
- Receipts cover verdicts and outcomes for ALLOW, WARN, BLOCK,
  REQUIRE_APPROVAL, CONTAIN, and KILL_SWITCH.
- Domain-separated SHA-256 digests bind canonical core and receipt bytes.
- Ed25519 signatures use a purpose-bound `receipt-signing` key.
- Strict JSON decoding rejects duplicate keys, folded keys, unsafe integers, and
  unknown fields.
- URL credentials are stripped. Pre/post DLP redaction checks fail closed if a
  known secret pattern remains (`ErrSecretLeak`).

### Local flight recorder

- `internal/flightrecorder` appends segmented JSONL under the evidence storage
  directory.
- Entries have monotonic sequence numbers, `prev_entry_hash`, `entry_hash`,
  `prev_receipt_hash`, and `receipt_hash`.
- Optional signed checkpoints are written at a configured interval.
- Storage enforces `0700` directory and `0600` file modes on Unix, rejects
  symlinks/devices, and holds a non-blocking lifetime-exclusive OS writer lock
  plus an in-process owner registry; a second live writer fails with
  `ErrWriterActive`. The diagnostic `recorder.lease` is replaced after crash
  recovery and is never trusted for ownership.
- Segments and manifests detect gaps, truncation, reordering, and tampering.
- `fsync_policy` controls durability (`every_entry`, `checkpoint`, `none`).
- `fail_policy` controls whether evidence failure blocks operations.
- Retention and storage ceilings are configurable; pruning leaves a manifest
  anchor.

### Offline verification and export

- `internal/evidence/verify.go` verifies directories, segments, standalone
  receipts, and checkpoints offline.
- Statuses are `VALID`, `INVALID`, `INCOMPLETE`, `UNTRUSTED`, and `UNSUPPORTED`.
- The result separates chain integrity (`ChainIntact`) from signature
  authenticity (`AuthenticityVerified`).
- Export preserves verification state and redaction invariants in JSON and
  JSONL.
- The local demo verifies 11/11 events and shows tamper detection: a changed
  verdict gives `Status: INVALID`, exit code 3, and a hash/sequence anomaly.
  This is an internal demonstration, not independent validation.

### Remote evidence

`internal/evidence/remote` adds persistent per-sink queues (`0700`/`0600`),
bounded retries with backoff, idempotency keys, TLS verification, SSRF-guarded
endpoints, acknowledgement parsing, checkpoint publishing, and optional remote
cross-verification. Remote records cannot upgrade a local `INVALID` chain.
Delivery proofs are not retention proofs. `best_effort` is the remote delivery
default; `fail_closed` is available. A receiver can delete or alter data after
acknowledgement.

### Evidence limits

- A local attacker with the signing key can forge a consistent local chain.
- Deletion is detectable only when remote checkpoints or an independent copy
  retain the missing sequence.
- Remote retention, immutability, and receiver compromise are outside Watchman.
- Telemetry queues are in memory and can lose queued events on crash.

## 9. Known limitations

The full register is in [docs/known-limitations.md](../known-limitations.md).
The main limits are repeated here so the reviewer does not need to search for
them.

### High architectural limits

- **R-01 / L-01 — Direct subprocess and unproxied network bypass.**
  `watchman exec` and MCP stdio children can open TCP, UDP, or Unix sockets
  directly. Process supervision, kill switch, and containment still apply, but
  SSRF, DNS pinning, DLP, prompt-injection, policy, and approval controls do not
  inspect those sockets.
- **R-02 / L-02 — Opaque CONNECT/HTTPS without TLS interception.** With the
  default `tls_interception.enabled: false`, only destination, port, optional
  SNI, DNS pinning, and SSRF are checked. Inner encrypted payload is not
  content-inspected.

### Medium and low limitations

- TLS interception requires a local CA that clients trust (`L-03`).
- Streaming inspection uses a bounded window; forwarded content cannot be
  retracted (`L-04`).
- WebSocket binary frames are uninspected if explicitly allowed (`L-05`).
- MCP upstream dialer allows private addresses (`L-06`).
- Prompt injection and DLP are pattern/heuristic based (`L-07`).
- Remote evidence delivery is best effort by default and receiver retention is
  not proven (`L-08`, `L-09`).
- One evidence writer and one Kubernetes replica (`L-10`).
- Kubernetes NetworkPolicy is IPv4-only and CNI-dependent (`L-11`).
- Windows/WASM platform differences (`L-12`).
- Admin token is a separate high-value trust path (`L-13`).
- DNS servers and host overrides are trusted configuration (`L-14`).
- Container and cluster runtime were not executed in the authoring environment
  (`L-15`).

### Other documented limits

- Pattern-based detection can produce false positives and false negatives.
- Browser Shield `scan_head` sanitizes only the head of an oversized HTML body;
  the tail is unsanitized unless `oversize_action: block` is set.
- HTTP `/fetch` buffers the response; SSE streaming is on forward/MITM paths.
- `streaming_inspection.action: strip` is treated as block for streams.
- OTLP export is recognized by configuration validation but not implemented.
- Telemetry queues are in memory, and metrics are process-local.
- Platform release targets differ in runtime verification; see
  [Platform support](../platform-support.md).
- Keyless signing and GitHub attestations were not executed from GitHub-hosted
  runners in the authoring environment.
- The repository has no version tag, no formal owner acceptance for R-01/R-02,
  and no independent audit.

## 10. Relevant source-code entry points

| Area | Entry points |
|---|---|
| CLI startup and commands | `cmd/watchman/main.go`, `internal/cli/root.go`, `internal/cli/runtime/run.go`, `internal/cli/runtime/mcp.go`, `internal/cli/runtime/exec_cmd.go`, `internal/cli/runtime/admin_client.go` |
| Config loading and validation | `internal/config/load.go`, `internal/config/defaults.go`, `internal/config/validate.go`, `internal/config/validate_telemetry.go`, `internal/config/canonical.go`, `internal/config/policy_integrity.go` |
| URL and SSRF scanning | `internal/scanner/url.go`, `internal/scanner/core.go`, `internal/scanner/dnsresolver.go`, `internal/destination/floor.go`, `internal/destination/domain.go`, `internal/destination/embedded.go` |
| DLP and prompt scanning | `internal/scanner/dlp_text.go`, `internal/scanner/env_secrets.go`, `internal/scanner/canary.go`, `internal/scanner/prompt_response.go`, `internal/scanner/decode.go`, `internal/scanner/content_entropy.go` |
| Network validation and dialing | `internal/network/classify.go`, `internal/network/resolve.go`, `internal/network/dial.go`, `internal/proxy/dialer.go` |
| Fetch and forward proxy | `internal/proxy/proxy.go`, `internal/proxy/forward.go`, `internal/proxy/pipeline.go`, `internal/proxy/sni.go` |
| Streaming and WebSocket | `internal/proxy/sse_stream.go`, `internal/proxy/websocket.go`, `internal/httpstream/stream.go`, `internal/httpstream/sse.go`, `internal/wsutil/wsutil.go` |
| Protocol and JSON safety | `internal/protocol/httpguard.go`, `internal/jsonscan/jsonscan.go`, `internal/responseencoding/` |
| MCP listener and bridges | `internal/mcp/proxy_http.go`, `internal/mcp/proxy_stdio.go`, `internal/mcp/proxy_ws.go`, `internal/mcp/transport/` |
| MCP inspection and policy | `internal/mcp/inspect.go`, `internal/mcp/jsonrpc/jsonrpc.go`, `internal/mcp/tools/tools.go`, `internal/mcp/policy/policy.go`, `internal/mcp/chains/chains.go`, `internal/mcp/a2a.go` |
| Decision and enforcement | `internal/decision/decision.go`, `internal/enforce/engine.go`, `internal/enforce/admin_api.go` |
| Approvals | `internal/approval/approval.go`, `internal/approval/tty.go` |
| Containment and kill switch | `internal/containment/containment.go`, `internal/killswitch/killswitch.go`, `internal/killswitch/conn_registry.go` |
| Evidence and receipts | `internal/receipt/receipt.go`, `internal/receipt/signing.go`, `internal/flightrecorder/recorder.go`, `internal/flightrecorder/storage.go`, `internal/evidence/verify.go`, `internal/evidence/export.go`, `internal/evidence/remote/` |
| Process supervision | `internal/process/supervisor.go`, `internal/process/capabilities.go`, `internal/process/supervisor_linux.go`, `internal/process/supervisor_darwin.go`, `internal/process/supervisor_unix.go`, `internal/process/supervisor_windows.go` |
| File, skill, and rule scanning | `internal/filescan/filescan.go`, `internal/skillscan/scan.go`, `internal/skillscan/lock.go`, `internal/rules/verify.go`, `internal/rules/loader.go`, `internal/rules/freshness.go`, `internal/signing/signing.go` |
| Shield and media | `internal/shield/shield.go`, `internal/media/media.go` |
| Telemetry and redaction | `internal/telemetry/metrics.go`, `internal/telemetry/exporters.go`, `internal/telemetry/runner.go`, `internal/audit/audit.go`, `internal/redact/redact.go` |
| Egress registry | `internal/egress/registry.go`, `internal/egress/callsites.go`, `internal/egress/check.go` |
| Admin CLI | `internal/cli/runtime/killswitch_cmd.go`, `contain_cmd.go`, `approve_cmd.go` |
| Evidence CLI | `internal/cli/evidence/evidence.go`, `internal/cli/evidence/remote_cmds.go`, `internal/cli/evidence/verify_remote_cmd.go` |
| Deployment and scripts | `Dockerfile`, `compose.yaml`, `deploy/docker/`, `deploy/kubernetes/`, `scripts/check-deployment-security.sh`, `scripts/check-security-drift.sh`, `scripts/check-toolchain-consistency.sh`, `scripts/verify-release.sh` |
| CI and release | `.github/workflows/ci.yml`, `.github/workflows/security-continuous.yml`, `.github/workflows/fuzz-scheduled.yml`, `.github/workflows/release.yml` |

## 11. Security test inventory

### Test layout

- 178 Go test files exist under `internal/` and `cmd/`.
- Test suites cover scanner, destination/network, proxy, MCP/A2A, enforcement,
  approval, containment, kill switch, evidence, flight recorder, receipts,
  signing, rules, filescan, skillscan, telemetry, config, process, and CLI.
- Security test map: [docs/security-testing.md](../security-testing.md).
- Fuzz targets: [docs/fuzzing.md](../fuzzing.md).
- Local demo: [examples/demo/README.md](../../examples/demo/README.md).

### Key test evidence

| Area | Representative tests and files |
|---|---|
| Prompt injection, obfuscation, core floor | `internal/scanner/phase9_3_adversarial_test.go`, `internal/scanner/scanner_test.go`, `internal/scanner/decode_test.go`, `internal/proxy/phase8_7_e2e_test.go` |
| DLP and redaction | `internal/scanner/dlp_test.go`, `internal/scanner/phase7a_test.go`, `internal/redact/redact_test.go`, `internal/proxy/phase8_8_redteam_test.go`, `internal/evidence/evidence_test.go` |
| SSRF, DNS rebinding, redirects | `internal/network/security/security_test.go`, `internal/network/*_test.go`, `internal/proxy/phase8_3_test.go`, `internal/proxy/phase8_7_e2e_test.go`, `internal/scanner/phase9_3_adversarial_test.go` |
| Protocol and parsing | `internal/protocol/httpguard_test.go`, `internal/httpstream/*_test.go`, `internal/wsutil/*_test.go`, `internal/mcp/jsonrpc/*_test.go`, `internal/jsonscan/phase8_4_test.go` |
| MCP/A2A tool security | `internal/mcp/mcp_test.go`, `internal/mcp/phase9_2_remediation_test.go`, `internal/mcp/phase9_3_adversarial_test.go`, `internal/mcp/tools/*_test.go`, `internal/mcp/policy/*_test.go`, `internal/mcp/chains/*_test.go`, `internal/mcp/a2amethods/methods_test.go`, `internal/mcp/transport/*_test.go` |
| Approvals, containment, kill switch | `internal/approval/approval_test.go`, `internal/approval/phase9_3_adversarial_test.go`, `internal/containment/containment_test.go`, `internal/killswitch/killswitch_test.go`, `internal/enforce/enforce_test.go` |
| Evidence integrity and tamper detection | `internal/receipt/receipt_test.go`, `internal/flightrecorder/recorder_test.go`, `internal/evidence/evidence_test.go`, `internal/evidence/remote_verify_test.go`, `internal/evidence/remote/*_test.go`, `internal/cli/evidence/evidence_test.go` |
| Config and policy integrity | `internal/config/config_test.go`, `internal/config/phase2_config_test.go`, `internal/config/phase9_3_adversarial_test.go`, `internal/enforce/phase8_11_test.go` |
| File, skill, rule, and signing security | `internal/filescan/filescan_test.go`, `internal/skillscan/skillscan_test.go`, `internal/rules/rules_test.go`, `internal/signing/signing_test.go`, `internal/cli/skillscan_test.go` |
| Telemetry and health | `internal/telemetry/*_test.go`, `internal/cli/diag/health_test.go`, `internal/cli/diag/check_test.go` |
| End-to-end integration | `internal/egress/integration_test.go`, `internal/integration/phase11_2_e2e_test.go`, `internal/proxy/phase8_7_e2e_test.go`, `internal/proxy/phase7c_integration_test.go` |
| Deployment static checks | `scripts/check-deployment-security.sh`, `scripts/check-security-drift.sh`, `scripts/check-toolchain-consistency.sh`, `.github/workflows/` |

### Fuzz testing

There are 32 fuzz entry points in the test tree, covering receipts, evidence
verification, remote records, config, admin API, approval digests, destination
parsing, normalization, URL/response scanning, decoding, content entropy,
Keccak, SSE parsing, MCP/A2A inspection, JSON-RPC validation, MCP listener
validation, WebSocket fragments/frame headers, seed phrases, media metadata,
sessions, network classification/resolution/policy, redirect validation,
client hello SNI, request/response framing, JSON duplicate keys, and request
body decoding.

`make fuzz-smoke` and CI run all 32 targets at 10 seconds each. The nightly
workflow runs each target at 180 seconds. Fuzzing is bounded and has no
checked-in corpus directories yet.

### Test and validation gaps

The Phase 9.4 closure record lists these partial test or environment gaps:

- **T-06:** Concurrent hot reload during in-flight MCP requests under `-race`.
- **T-08:** Kill switch and containment during active SSE, WebSocket, and MCP
  HTTP streams.
- **T-09:** Real filesystem symlink-swap races.
- **T-13:** Per-transport MCP private and metadata SSRF tests.
- **T-14:** Windows-specific process and file-permission tests.
- Live Docker/Compose runtime was not executed in the authoring environment.
- Live Kubernetes cluster, CNI NetworkPolicy, and storage driver behavior were
  not executed.
- Remote evidence sink runtime and Windows/WASM runtime were not executed.
- GitHub-hosted release signing, attestations, registry publication, and
  multi-arch container verification were not executed locally.
- `gitleaks` was not available locally; it is configured for CI.
- Some older Phase 9.1 tests were added in Phase 9.2/9.3; check the current test
  tree rather than relying only on the older audit list.

Internal testing evidence from the project includes Phase 9.4 records of full
`go test`, race tests, fuzz smoke, govulncheck, staticcheck, deployment checks,
and focused test runs. These are **internal validation results**, not an
independent assessment.

## 12. Previous remediation history

The following fixes and decisions are recorded in repository reports. They were
performed by the project, not an external auditor.

| Phase or ID | Issue | Severity | Status | Evidence |
|---|---|---|---|---|
| Phase 8.8 `RTM-001` | `BrowserShield` `ShieldOversizeScanHead` discarded sanitized HTML head output for oversized responses. | Medium | Fixed and retested | `internal/proxy/phase8_8_redteam_test.go`, [Phase 8.8 report](../security/phase-8.8-redteam-report.md) |
| Phase 8.8 `RTM-002` | `handleConnect` and `relayWebSocket` used unbounded connection registration, allowing per-session cap bypass. | Medium | Fixed and retested | `internal/proxy/forward.go`, `internal/proxy/websocket.go`, `TestRedTeamAttackSurfaceF_PerSessionTunnelConnLimit` |
| Phase 8.10 `P87-001` | Docker example defaulted `evidence.fail_policy` to `warn`. | High | Fixed | `deploy/docker/watchman.yaml.example`, `scripts/check-deployment-security.sh` |
| Phase 8.10 `P87-002` | `watchman check --url` could echo URL credentials or query tokens. | High | Fixed | `internal/cli/diag/check.go`, `TestCheckCommandRedactsURLCredentialsAndQuerySecrets` |
| Phase 8.10 `P87-003` | CI fuzz smoke omitted five Phase 8.2/8.3 fuzz targets. | Medium | Fixed | `.github/workflows/ci.yml`, [Phase 8.10 report](../security/phase-8.10-assessment-report.md) |
| Phase 9.1 `F-01` | MCP HTTP listener allowed Host/DNS-rebinding and unauthenticated non-loopback binds. | Medium | Fixed | `internal/mcp/proxy_http.go`, `internal/cli/runtime/mcp.go`, Phase 9.2 regression tests |
| Phase 9.1 `F-02` | MCP bearer token comparison was not constant-time. | Low | Fixed | `internal/mcp/proxy_http.go`, `TestPhase92MCPListenerConstantTimeAuth` |
| Phase 9.1 `F-03` | MCP host context was empty and SSE cross-event scanning dropped suppressions. | Low | Fixed | `internal/mcp/inspect.go`, `internal/mcp/proxy_http.go`, `TestPhase92MCPHTTPSSESuppressParity` |
| Phase 9.1 `F-04` | Evidence failure policy defaulted to `warn`. | Medium | Fixed | `internal/config/defaults.go`, `TestPhase92DefaultEvidenceFailClosed` |
| Phase 9.1 `F-05` | MCP input and tool scanning were disabled by default. | Medium | Fixed for default scanning; optional controls remain opt-in with warning | `internal/config/defaults.go`, `internal/config/load.go`, `internal/cli/runtime/mcp.go` |
| Phase 9.1 `F-06` | Non-loopback mediation listeners had no exposure validation. | Low | Mitigated with warnings; MCP non-loopback requires token | `internal/config/validate.go`, Phase 9.2 tests |
| Phase 9.1 `F-07` | Supervised child processes bypass network mediation. | High architectural | Not fixed; documented with deployment guardrail | `docs/known-limitations.md`, `docs/threat-model.md`, [Phase 9.2 remediation](../security/phase-9.2-remediation.md) |
| Phase 9.3 `F9.3-01` | `response_scanning.exempt_domains` bypassed immutable core prompt-injection rules. | High | Fixed with failing-before-fix regression test | `internal/scanner/prompt_response.go`, `internal/scanner/phase9_3_adversarial_test.go` |
| Phase 9.3 environment findings | Local Go 1.26.0 showed standard-library vulnerabilities fixed in 1.26.12; local gitleaks unavailable; Docker daemon unavailable. | Environment | Pinned toolchain and CI checks; runtime still unvalidated locally | [Phase 9.3 report](../security/phase-9.3-adversarial-validation.md) |

Phase 9.4 closure conclusion: all Critical findings in Phase 9 were resolved or
not present; no open Critical or fixed-scope High implementation defect
remained. Two High architectural limitations remain and have not received formal
project-owner acceptance. Phase 9.4 also records that its changes were
uncommitted and that release engineering should start from a reviewed commit.

## 13. Unresolved security findings and open items

### High architectural risks requiring decision

1. **R-01 / L-01 — Direct child or unproxied network bypass.**
   - Current state: documented; process controls apply; network inspection does
     not cover direct sockets.
   - Required owner decision: accept with deployment guardrails (network
     namespace, container egress policy, host firewall, or Kubernetes
     NetworkPolicy forcing traffic through Watchman), or block release for
     OS-level isolation work.
   - Review question: can the documented guardrail be enforced and verified in
     target deployments? Are there Windows/macOS equivalents?

2. **R-02 / L-02 — Opaque CONNECT/HTTPS without TLS interception.**
   - Current state: documented; CONNECT metadata and dial controls apply; no
     payload inspection without TLS interception.
   - Required owner decision: accept with deployment guardrails (enable TLS
     interception with a managed CA, or use a trusted TLS-terminating egress
     gateway), or block release for mandatory payload inspection.
   - Review question: are CA distribution, rotation, passthrough, and failure
     modes secure in the intended environment?

### Medium and low residual risks

Documented in [Phase 9.2](../security/phase-9.2-remediation.md) and
[known limitations](../known-limitations.md): `L-03` through `L-15` cover TLS CA
trust, streaming windows, binary WebSocket frames, MCP private upstreams,
pattern detection, remote evidence best effort/retention, single writer,
Kubernetes NetworkPolicy limits, platform differences, admin token trust, DNS
trust, and unexecuted container/cluster runtime.

### Test and validation gaps

- T-06, T-08, T-09, T-13, and T-14 remain partial test gaps per Phase 9.4.
- Live Docker/Compose runtime and Kubernetes cluster tests were not executed.
- Remote evidence sink runtime was not executed.
- Windows and macOS runtime behavior is not tested in CI.
- `gitleaks` was not run locally.
- GitHub-hosted signing, attestations, registry publication, and multi-arch
  container verification were not executed locally.
- Internal reports note that some CI workflows were validated with `actionlint`
  rather than executed on GitHub-hosted runners in the authoring environment.

### Release and process gaps

- No version tag exists. Supported-version policy is `main` only until releases
  begin.
- No formal project-owner sign-off is recorded for R-01 and R-02 in Phase 9.4.
- `SECURITY.md` requires the project owner to enable GitHub private vulnerability
  reporting and confirm that the form works.
- The working tree contains uncommitted changes. A formal review must use a
  frozen commit.
- No independent security assessment or certification has been performed.
- The security control mapping document does not claim compliance with OWASP,
  MITRE ATLAS, NIST AI RMF, or any other framework.

## Areas requiring external expert review

The project needs independent review in these areas, in priority order:

1. **Network mediation and SSRF/DNS pinning.** Test IPv4/IPv6 special-purpose
   ranges, embedded IPv4 forms, IPv6 zones, IDNA and alternate host spellings,
   DNS mixed answers and rebinding, redirect chains, proxy environment bypass,
   connection reuse, and dial-time races. Check that every mediated outbound
   path uses the pinned dialer and policy floor.
2. **Protocol parsing and request smuggling.** Review HTTP/1.1 and HTTP/2
   framing, header limits, CL/TE conflicts, CONNECT handling, SSE parsing,
   WebSocket fragmentation, JSON duplicate/folded keys, Unicode normalization,
   and parser differentials in MCP JSON-RPC.
3. **Policy enforcement correctness and concurrency.** Audit verdict precedence,
   immutable floor, `enforce: false` downgrade behavior, policy reload races,
   approval consumption and substitution, kill switch and containment during
   active streams, cross-transport consistency, and evidence failure behavior.
4. **Detection effectiveness.** Assess prompt-injection, obfuscation, DLP,
   entropy, tool poisoning, drift, taint/chain analysis, and streaming-window
   bypasses. Test both false negatives and false positives. Check whether mobile
   or transformed payloads evade core rules.
5. **Evidence and cryptography.** Review receipt canonicalization, domain
   separation, Ed25519 usage, key purpose binding, key storage, checkpoint
   signing, chain and truncation verification, remote verification, rollback
   detection, redaction invariants, and the local-key-compromise model.
6. **MCP and A2A security.** Review tool schema checks, poisoning detectors,
   persistent baseline identity, Host/Origin/auth checks, listener exposure,
   session binding, A2A card handling, upstream private-address policy, and
   behavior under malformed or oversized messages.
7. **Secret handling and filesystem safety.** Test redaction in logs, errors,
   findings, receipts, evidence export, and telemetry. Review symlink and TOCTOU
   behavior, token/key permission checks, atomic writes, lock behavior, and
   platform differences.
8. **Process isolation and host egress.** Verify that process supervision claims
   match platform behavior. Test workspace validation, environment
   sanitization, process-tree teardown, and direct-socket bypass. Assess the
   adequacy of recommended network namespace, firewall, and Kubernetes
   guardrails.
9. **Deployment and supply chain.** Review Dockerfile, Compose, Kubernetes
   manifests, NetworkPolicy assumptions, secret mounts, non-root and read-only
   settings, init container behavior, single-replica design, CI permissions,
   Action pins, release scripts, SBOM, and artifact verification. Run live
   container and cluster tests in a controlled environment.
10. **Resource exhaustion and availability.** Test parser memory, oversized
    bodies and nesting, stream and event limits, connection and queue caps,
    concurrent reload, evidence queue saturation, metrics cardinality, and
    fail-closed availability impact.
11. **Claim and documentation accuracy.** Compare the security model, threat
    model, known limitations, CLI/config docs, and
    [security control mapping](../security-control-mapping.md) against actual
    code and tests. Flag overstated claims, missing limits, and default
    mismatch risks.

## Auditor notes and practical scope

### What is in the package

- Source code and tests in the repository.
- `docs/security/phase-*.md`: project-authored audit, remediation, red-team,
  closure, and phase reports.
- `docs/architecture.md`, `docs/security-model.md`, `docs/threat-model.md`,
  `docs/known-limitations.md`, `docs/security-testing.md`, `docs/fuzzing.md`,
  `docs/operations.md`, `docs/configuration.md`, `docs/cli.md`,
  `docs/platform-support.md`, `docs/versioning.md`, `docs/release-engineering.md`.
- `docs/security-control-mapping.md`: framework mapping with coverage labels.
- `SECURITY.md`: disclosure and response process.
- Deployment assets in `Dockerfile`, `compose.yaml`, `deploy/`, `scripts/`.
- Demonstration in `examples/demo/` and local fixture in `examples/local-mcp/`.

### Baseline check commands

These are internal verification commands. Passing them is not an independent
audit.

```bash
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
make check-toolchain
make check-deploy
make check-drift
make fuzz-smoke
make security-assurance
docker compose config -q
kubectl kustomize deploy/kubernetes >/dev/null
```

Some checks need tools or environments that were not present in the authoring
environment: Docker daemon, Kubernetes cluster, `staticcheck`, `gitleaks`,
`cosign`, `gh`, and a live remote evidence sink.

### Suggested review outputs

An external reviewer should produce:

- Scope, commit, environment, and limitations of the assessment.
- Findings with severity, reproduction, affected components, and evidence.
- Assessment of the 27-path registry and any untracked paths.
- Assessment of unresolved risks R-01/L-01 and R-02/L-02 and their deployment
  guardrails.
- Test coverage gaps and concrete regression tests.
- Documentation accuracy findings.
- A clear statement of what was tested, what was not tested, and what remains
  unknown.

## Final status

This package is ready for scoping and external review, subject to the
conditions in the summary. It does not hide known weaknesses:

- Two High architectural risks remain open and need owner decisions.
- Several test, platform, container, cluster, and signing runtime gaps remain.
- Pattern and heuristic controls can fail.
- Direct unproxied traffic and opaque HTTPS remain outside full inspection.
- Internal testing and project reports are not independent certification.

No independent security audit has been performed yet.
