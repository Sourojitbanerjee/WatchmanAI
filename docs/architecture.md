# Watchman Architecture

Watchman is an independently developed, Apache License 2.0 security boundary for AI agents. It mediates supported network, MCP, A2A, file, and process paths, enforces policy, and produces verifiable evidence.

## 1. Scope

Watchman is organized into separate components for configuration, detection, mediation, enforcement, evidence, and deployment. All shipped components use the Apache License 2.0. Third-party attribution notices are in [NOTICE](../NOTICE).

---

## 2. Licensing and Included Scope

Watchman is distributed under the Apache License 2.0. All shipped Watchman components use that license and include the attribution in `NOTICE`. Non-Apache-licensed enterprise components are not included.

Watchman uses its own product names, header prefixes, configuration paths, and key domains (`watchman`, `Watchman`, `X-Watchman-*`, `WATCHMAN_*`, `watchman-ed25519-*-v1`, `watchman-skill-lock.yaml`, `~/.watchman`, `/etc/watchman/watchman.yaml`).

---

## 3. Architecture Map

| Layer | Implemented Watchman Packages | Status |
|---|---|---|
| Entrypoint & CLI | `cmd/watchman`, `internal/cli/*` (`diag`, `evidence`, `generate`, `presets`, `rules`, `runtime`, `scan`, `signing`, `telemetry`), `internal/cliutil` | Implemented |
| Filesystem & JSON Safety | `internal/secperm`, `internal/securefile`, `internal/atomicfile`, `internal/jsonscan` | Implemented |
| Configuration & Presets | `internal/config`, `configs/*.yaml` | Implemented |
| Normalization, Destination & Seeds | `internal/normalize`, `internal/destination`, `internal/seedprotect`, `internal/finding`, `internal/blockreason`, `internal/decision` | Implemented |
| Core Detection Engine | `internal/scanner` (URL, DNS resolver, decode, validators, entropy, env secrets, SigV4, canary, DLP text, prompt response, rate limit, data budget, remediation) | Implemented |
| Static Supply-Chain & Bundles | `internal/filescan`, `internal/skillscan`, `internal/signing`, `internal/rules` | Implemented |
| Network & MCP Mediation | `internal/proxy`, `internal/network`, `internal/egress`, `internal/protocol`, `internal/mcp` (A2A methods, chains, JSON-RPC, policy, tools, transport), `internal/wsutil`, `internal/certgen`, `internal/shield`, `internal/media`, `internal/httpstream`, `internal/responseencoding`, `internal/reqpolicy`, `internal/redact`, `internal/audit`, `internal/session`, `internal/integration` | Implemented |
| Enforcement & Isolation | `internal/enforce`, `internal/killswitch`, `internal/containment`, `internal/approval`, `internal/process` | Implemented |
| Evidence & Flight Recorder | `internal/receipt`, `internal/flightrecorder`, `internal/evidence`, `internal/evidence/sink`, `internal/evidence/remote`, `internal/cli/evidence` | Implemented |
| Operations & Telemetry | `internal/telemetry`, `watchman health`, `watchman telemetry status`, Docker and Compose assets, Kubernetes manifests, CI workflows | Implemented |
| Deployment & Release | `Dockerfile`, `compose.yaml`, `deploy/docker/`, `deploy/kubernetes/`, `.github/workflows/`, release scripts | Implemented in repository; runtime checks depend on the target environment |
| Documentation & Demonstration | `docs/`, `examples/local-mcp/`, `examples/demo/`, `examples/quickstart/` | Implemented |

Project phases:

- Phase 1: configuration foundation and CLI.
- Phase 2: detection engine and security scanning.
- Phase 3: network, MCP, and agent communication mediation.
- Phase 4: enforcement, approvals, and runtime isolation.
- Phase 5: cryptographic evidence and flight recorder.
- Phase 6: remote evidence, deployment, and release engineering.
- Phase 7: extended security capabilities and hardening.
- Phase 8: network boundary audit, protocol hardening, adversarial testing, and continuous assurance.
- Phase 9: security audit, remediation, adversarial validation, and closure.
- Phase 10: release engineering and release candidate validation.
- Phase 11: installation, integration, troubleshooting, and behavior documentation.
- Phase 12: framework mapping, disclosure policy, and independent review readiness.
- Phase 13: open-source governance and repository maintenance.
- Phase 16: security architecture remediation and adversarial validation (network isolation mode, explicit CONNECT inspection scope, TLS failure evidence, and test-gap coverage).

Some deployment behaviors need a Docker daemon or a Kubernetes cluster. The
repository marks these separately from local code tests. See
[Known Limitations](known-limitations.md) and
[Production Readiness](production-readiness.md).

---

## 4. Phase 2 Detection Data Flow

```text
  URL Input ──▶ normalize.URLInput ──▶ Stage 1-4 (Length, CRLF, Scheme, Parse, Traversal)
                                         │
                                         ▼
                                   Stage 5-7 (Allowlist, Blocklist, Core SSRF Literal Floor)
                                         │
                                         ▼
                                   Stage 8-10 (SigV4 Carve-Out, Core DLP, Configurable DLP / Canary / Seed)
                                         │
                                         ▼
                                   Stage 11-13 (Path/Query Entropy, Subdomain Entropy, Nested URLs)
                                         │
                                         ▼
                                   Stage 14 (Resolver Lookup ─▶ ParseResolved ─▶ Metadata/Private CIDR Check)
                                         │                      └─ DialScanSnapshot ─▶ ValidateDialTarget
                                         ▼
                                   Stage 15-16 (Sliding-Window Rate Limit / Data Budget)
```

For Phase 3–4 runtime dialing, `Scanner.ValidateDialTarget` validates every concrete resolved `net.IP` at connect time against `DialScanSnapshot` and the metadata/private floor so DNS responses cannot rebind between URL evaluation and TCP socket connection.

---

## 5. Runtime Request Flow

```text
  Agent or tool
      │
      ├── HTTP /fetch or forward proxy ──▶ URL scan, SSRF, DLP, response scan
      ├── WebSocket proxy ───────────────▶ frame scan, compression strip, limits
      ├── MCP proxy or listener ─────────▶ input scan, tool scan, tool policy, response scan
      ├── Supervised child ──────────────▶ process supervision; opt-in OS network denial (`sandbox.network_mode: deny`)
      └── Admin API ─────────────────────▶ kill switch, containment, approvals
      │
      ▼
  Policy decision (ALLOW / WARN / BLOCK / REQUIRE_APPROVAL)
      │
      ├── Enforcement and containment
      └── Signed receipt and hash-chained evidence
              │
              └── Optional remote delivery queue
```

Phase 16 details:

- CONNECT decisions are explicitly tagged with `inspection_scope`
  (`opaque_connect`, `opaque_passthrough`, `tls_intercept`, or `unavailable`)
  and `payload_inspection` (`unavailable` or
  `available_after_tls_handshake`). Opaque tunnels never claim payload
  inspection; the 200 response advertises the scope in
  `X-Watchman-Inspection-Scope`, and evidence summaries include an
  `[watchman_inspection: ...]` marker.
- TLS interception fails closed when enabled without a loaded CA cache. Client
  handshake failures record blocked `tls_handshake_failed` evidence; upstream
  certificate validation failures record blocked `tls_validation_failed`
  evidence and return HTTP 502. Hot reload rejects TLS CA/cache setting changes.
- Active SSE, WebSocket, CONNECT, and MCP HTTP SSE streams register in the
  shared `ConnRegistry` so a kill switch tears them down and records partial
  delivery (`stream_cancelled`, `partial_forwarded`).
- `sandbox.network_mode: inherit` remains the default. `deny` enforces macOS
  Seatbelt `(deny network*)` or Linux `CLONE_NEWNET` and fails closed where it
  cannot be enforced. The architecture still does not claim complete traffic
  mediation; see `docs/phase16-security-remediation-report.md`.

Evidence verification runs offline with `watchman evidence verify`. Remote
delivery does not prove that a remote system retains evidence immutably.

---

## 6. Toolchain Requirement (`go 1.26` & `gobwas/ws v1.5.0`)

`go.mod` requires Go 1.26.0 and pins `toolchain go1.26.12`. CI, release, and container builds use the same patch version. `github.com/gobwas/ws v1.5.0` requires Go 1.26 and is kept at `v1.5.0` for bounded WebSocket handling (`wsutil.MaxMessageSize`), handshake timeout binding, and pre-allocation safeguards. Local builds use the toolchain directive; release checks require Go 1.26.12.
