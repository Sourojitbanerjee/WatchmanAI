# Watchman Phase 7 Implementation Roadmap

**Prerequisite:** Complete Phase 7 Gap Analysis ([phase7-gap-analysis.md](phase7-gap-analysis.md)).
**Strategy:** Implement incrementally across independent, merge-ready substages (**7A -> 7I**), preserving all Phase 1–6 guarantees, config defaults, test suites, fuzz targets, and Apache-2.0 licensing. Stop for review and full validation between every substage.

---

## Proposed Execution Order & Rationale

```text
  Stage 7A (DLP, Entropy, Split Strings, Crypto Addresses)
     │
     ▼
  Stage 7B (HTTP SSE Streaming, Rolling Cross-Event Windows, Streaming Redaction)
     │
     ├──▶ Stage 7C (MCP Schema Poisoning, Persistent Baselines, Server Trust, Resource Policy)
     │       │
     │       ▼
     │    Stage 7F (Workspace Integrity Monitoring / FileSentry & Git Protection)
     │
     ├──▶ Stage 7D (Safe Agent Integration Ecosystem: Claude Code, Cursor, VS Code, Cline, Zed, Codex, OpenCode)
     │       │
     │       ▼
     │    Stage 7E (Host Containment: Linux Landlock/Seccomp/NS + Hardened macOS Seatbelt)
     │
     ▼
  Stage 7G (Audit Packets, Standalone/WASM Verifier, Cross-Lang Vectors, Transparency Anchor)
     │
     ▼
  Stage 7H (Operator Experience: `doctor`, Extended `explain`, SARIF/Reports, Grafana/Alerts)
     │
     ▼
  Stage 7I (Adversarial Security Gauntlet & Regression Scorecard)
```

### Why This Sequence?
1. **7A & 7B First (Detection & Streaming Foundations):** Content-level entropy, split-fragment assembly, crypto-address detection, and SSE rolling inspection windows directly strengthen the core scanner used by MCP, HTTP, WebSocket, and Workspace Integrity later.
2. **7C & 7F Next (Agent Control Plane & Local Workspace):** Strong MCP schema/baseline/trust policies pair directly with runtime `FileSentry` / git-hook integrity checks before shipping developer client auto-wrapping.
3. **7D & 7E (Onboarding & OS Enforcement):** Safe integration discovery/wrapping (`7D`) puts Watchman on user developer workstations, which then benefits immediately from stronger Linux Landlock/Seccomp/Namespace and hardened macOS Seatbelt confinement (`7E`).
4. **7G & 7H (Ecosystem Verification & Operations):** Builds audit packets, decoupled verifier binaries/WASM/vectors, transparency anchoring, `watchman doctor`, SARIF/security reports, and observability dashboards over the complete signal surface.
5. **7I Last (Full-Surface Adversarial Gauntlet):** Tests every Stage 1–7H security control together under realistic multi-step attack scenarios and locks every bypass into CI regression tests.

---

## Stage-by-Stage Plan & Acceptance Gates

| Stage | Primary Packages / Deliverables | Validation Gate Required Before Next Stage |
|---|---|---|
| **7A** | `internal/addressprotect`, `internal/scanner` (`content_entropy.go`, expanded `dlp_patterns.go` + split JSON element matching), `configs/` | `go test -race ./...`, new fuzz target (`FuzzAddressProtect`), benchmark parity check (`BenchmarkScanTextForDLP_LargeJSONPayload`) |
| **7B** | `internal/httpstream` (`RollingScanner`, SSE relay + overlap redaction), `internal/mcp` (`proxy_http.go` cross-event SSE window), `internal/proxy` (`InspectHTTPResponse` SSE handling + streaming JSON extraction), `docs/known-limitations.md` | Cross-event SSE split injection & DLP tests, stream cancellation/OOM/backpressure tests with `-race`, fuzz tests |
| **7C** | `internal/mcp/tools` (schema inspection + persistent baselines), `internal/mcp/policy` (URI/resource rules), `internal/mcp/chains` (hashed taint tracking), server trust config + `watchman mcp baseline` | Persistent drift across restart test, taint flow exfil test, untrusted server digest block test, signed receipts verified |
| **7D** | `internal/integrate`, `internal/cli/integrate` (`scan`, `plan`, `apply`, `restore`, `status`) covering Claude Code, Cursor, VS Code, Cline, Zed, Codex, OpenCode fixtures | Multi-format JSON/JSONC/TOML fixture tests, symlink refusal, secret-free output checks, atomic restore identity check |
| **7E** | `internal/process` (Linux Landlock/Seccomp/User+NetNS child trampoline + hardened macOS Seatbelt network/credential deny profiles + updated `watchman sandbox probe`) | Honest capability probe tests, macOS `sandbox-exec` live bypass tests, Linux cross-compile + Linux kernel runtime note/Docker check |
| **7F** | `internal/filesentry` (runtime baseline, critical-file & git-hook protection, allowlist, bounded walk), wiring into `enforce`/`receipt`/`telemetry` + `watchman integrity` | Symlink/FIFO trap tests, git hook tamper block + signed receipt test, bounded CPU/memory tests under `-race` |
| **7G** | `internal/evidence` (`packet.go`, coverage reporting), `internal/anchor` (local + external transparency log client via pinned dialer), `cmd/watchman-verifier` + `js/wasm` target + golden vector fixtures + `schemas/` | Offline independent verifier parity tests (incl. external verifier check), `js/wasm` verifier build, SSRF/redirect refusal tests on anchors |
| **7H** | `internal/report` (SARIF / Markdown / JSON summaries), `internal/cli/diag/doctor.go`, expanded `internal/cli/explain.go`, `deploy/observability/` (Grafana dashboard JSON + Prometheus alerts) | Redaction tests on all report outputs, Prometheus metric-name consistency check against `internal/telemetry`, CLI E2E |
| **7I** | `internal/gauntlet`, `watchman gauntlet` CLI, `.github/workflows/` / `Makefile` integration, `docs/adversarial-gauntlet.md` | Full gauntlet execution passing 100% under `-race`, updated `docs/security-model.md` and `docs/known-limitations.md` |

---

## Cross-Cutting Safety Guardrails (All Substages)

- Zero changes to default failure postures (`fail_closed` stays fail closed; core floor stays immutable).
- Zero raw secret or credential leakage in logs, receipts, telemetry, SARIF, reports, or integration backups.
- Strict bounding on recursion depth, memory allocation, queue lengths, regex complexity, and timeouts.
- Explicit separation between compile/fixture validation and live kernel/container/cluster runtime verification in every stage completion report.
- No commits, tags, pushes, or artifact publishing without explicit operator approval.
