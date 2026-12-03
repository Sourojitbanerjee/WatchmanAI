# Watchman Architecture & Reference Analysis

Watchman is an independent, Apache License 2.0 AI-agent security firewall inspired by the open-source core architecture of [Pipelock](https://github.com/pipelab-org/pipelock).

## 1. Reference Snapshot Comparison

During initial reference analysis, three reference snapshots were inspected:

1. `Desktop/pipelock-main (1).zip` (timestamp `2026-12-03 10:00:17 IST`)
2. `Downloads/pipelock-main (1).zip` (timestamp `2026-12-03 17:03:12 IST`)
3. Upstream `https://github.com/pipelab-org/pipelock` (`HEAD` commit `83b846fe853c2a661a6d3797a4446d72ee916dd2`)

**Observed Difference:**
`Downloads/pipelock-main (1).zip` matches upstream `83b846fe853c2a661a6d3797a4446d72ee916dd2` (`perf(scanner): deduplicate repeated segments per view in segment decoding (#2356)`), whereas `Desktop/pipelock-main (1).zip` is one commit behind and lacks:
- Per-view `seen` / `seenClean` segment deduplication in `internal/scanner/core.go` and `internal/scanner/text_dlp.go`
- `internal/scanner/reassembly_large_json_test.go`

All architectural analysis in Watchman accounts for upstream `83b846fe853c2a661a6d3797a4446d72ee916dd2` as the latest upstream reference state.

---

## 2. Licensing & Legal Boundaries

The reference repository contains a strict dual-license boundary declared in its `NOTICE` and enforced by its `scripts/check-source-headers.sh`:

| Reference Component | Reference License | Watchman Policy |
|---|---|---|
| Core CLI, config, presets, scanner, proxy, MCP, sandbox, guard, kill switch, flight recorder, receipts, verifier, schemas, SDK, docs, Helm/Docker | Apache License 2.0 | Independently designed and implemented in Watchman under Apache License 2.0 with `NOTICE` attribution |
| `enterprise/` (multi-agent registry, per-agent budgets, Conductor fleet control plane, Fleet audit sink, OIDC/mTLS dashboard, coverage certs, exemptions, legal hold, SIEM forwarder, counterparty verification) | Elastic License 2.0 (ELv2) | **Excluded.** Not copied into Watchman. |
| `cmd/license-service/` & `//go:build enterprise` files | Elastic License 2.0 (ELv2) | **Excluded.** Not copied into Watchman. |
| Commercial Polar billing / license-gating (`assess` gate, `PIPELOCK_LICENSE_*`) | Commercial gating in reference | **Excluded.** Watchman does not enforce commercial license keys or include ELv2 code. |

Watchman uses its own product identity (`watchman`, `Watchman`, `X-Watchman-*`, `WATCHMAN_*`, `~/.watchman`, `/etc/watchman/watchman.yaml`), carries no Pipelock trademarks or logos, and preserves required upstream attribution in `NOTICE`.

---

## 3. Architecture Comparison (Reference vs. Watchman)

| Layer | Reference (Pipelock Core) | Watchman Architecture (Target Across 6 Phases) |
|---|---|---|
| Entrypoint & CLI | `cmd/pipelock`, `internal/cli/*`, `internal/cliutil` | `cmd/watchman`, `internal/cli/*`, `internal/cliutil` |
| Filesystem Security | `internal/secperm`, `internal/securefile`, `internal/atomicfile` | `internal/secperm`, `internal/securefile`, `internal/atomicfile` (Phase 1) |
| Configuration & Presets | `internal/config` (`KnownFields(true)`, single-doc YAML, security-boolean defaults, `CanonicalPolicyHash`), `configs/*.yaml` | `internal/config`, `configs/*.yaml` (Phase 1) |
| Detection Engine | `internal/scanner`, `internal/addressprotect`, `internal/seedprotect`, `internal/rules`, `internal/redact`, `internal/jsonscan` | Phase 2 |
| Network & MCP Mediation | `internal/proxy`, `internal/mcp`, `internal/wsutil`, `internal/session`, `internal/hitl`, `internal/certgen` | Phase 3 |
| Enforcement & Containment | `internal/killswitch`, `internal/sandbox`, `internal/guard`, `internal/filesentry` | Phase 4 |
| Evidence & Operations | `internal/receipt`, `internal/recorder`, `internal/signing`, `internal/metrics`, `internal/emit`, `cmd/pipelock-verifier` | Phase 5 (`cmd/watchman-verifier`) |
| Release & Hardening | `Dockerfile`, `charts/`, `deploy/`, `.github/workflows/`, `bench/` | Phase 6 |

---

## 4. Six-Phase Implementation Roadmap

1. **Phase 1 — Foundation & Watchman Identity**: Go module, licensing/`NOTICE`, atomic/secure filesystem primitives, strict YAML config schema/defaults/validation/canonical policy hash, embedded presets, root CLI (`version`, `presets`, `generate config`, `check`), documentation, and security tests.
2. **Phase 2 — Detection Engine**: 16-stage URL scanner, SSRF/DNS rebinding protection, DLP + checksum validators + env/file leak detection + encoded payload decoding, prompt injection & response scanning, file/skill Unicode scan, rule bundles, canary tokens.
3. **Phase 3 — MCP & Agent Boundary**: Fetch, forward (`CONNECT`/HTTP), WebSocket, reverse proxy, optional TLS interception, A2A scanning, Browser Shield, MCP stdio/HTTP/WS/SSE proxy, tool policy & chain detection, session binding.
4. **Phase 4 — Enforcement & Isolation**: Kill switch controller, adaptive enforcement & airlock session lockdown, cooperative `exec`, OS sandboxing (macOS Seatbelt / Linux namespaces, Landlock, seccomp), host containment (`contain`), `guard`, `file_sentry`.
5. **Phase 5 — Evidence, Verification & Operations**: Ed25519 signed action receipts, SHA-256 hash chaining, crash-safe flight recorder, offline `watchman verify-receipt` and standalone `watchman-verifier`, Prometheus `/metrics`, structured audit/SIEM emitters, `doctor` / `diagnose` / `preflight`.
6. **Phase 6 — Production Release & Final Hardening**: Container images, Helm chart, GitHub Action, benchmarks, fuzzing, reproducible builds, full security audit & release documentation.
