# Watchman Architecture & Reference Analysis

Watchman is an independent, Apache License 2.0 AI-agent security firewall inspired by the open-source core architecture of [Pipelock](https://github.com/pipelab-org/pipelock).

## 1. Reference Snapshot Baseline

All detection engine behavior aligns with upstream `pipelock` commit `83b846fe853c2a661a6d3797a4446d72ee916dd2` (`Downloads/pipelock-main (1).zip`), including per-view `seen`/`seenClean` segment deduplication (`core.go`, `text_dlp.go`, `reassembly_large_json_test.go`), rather than earlier snapshots.

---

## 2. Licensing & Legal Boundaries

| Reference Component | Reference License | Watchman Policy |
|---|---|---|
| Core CLI, config, presets, normalizer, destination/SSRF, DLP, seed-phrase, response scan, filescan, skillscan, jsonscan, signing, rules, future proxy/sandbox/receipts | Apache License 2.0 | Independently designed and implemented in Watchman under Apache License 2.0 with `NOTICE` attribution |
| `enterprise/` (Conductor fleet control plane, multi-agent registry, Fleet sinks, OIDC dashboard, counterparty verification, SIEM) | Elastic License 2.0 (ELv2) | **Excluded.** Not copied into Watchman. |
| `cmd/license-service/` & `//go:build enterprise` files | Elastic License 2.0 (ELv2) | **Excluded.** Not copied into Watchman. |
| Commercial license gating | Proprietary | **Excluded.** Watchman does not enforce commercial license keys. |

Watchman maintains clean product branding (`watchman`, `Watchman`, `X-Watchman-*`, `WATCHMAN_*`, `watchman-ed25519-*-v1`, `watchman-skill-lock.yaml`, `~/.watchman`, `/etc/watchman/watchman.yaml`) and carries no Pipelock trademarks or logos outside attribution in `NOTICE`.

---

## 3. Architecture Map (Phases 1–6)

| Layer | Implemented Watchman Packages | Phase |
|---|---|---|
| Entrypoint & CLI | `cmd/watchman`, `internal/cli/*`, `internal/cliutil` | Phases 1–5 |
| Filesystem & JSON Safety | `internal/secperm`, `internal/securefile`, `internal/atomicfile`, `internal/jsonscan` | Phases 1–2 |
| Configuration & Presets | `internal/config`, `configs/*.yaml` | Phases 1–2 |
| Normalization, Destination & Seeds | `internal/normalize`, `internal/destination`, `internal/seedprotect`, `internal/finding` | Phase 2 |
| Core Detection Engine | `internal/scanner` (`url`, `dnsresolver`, `decode`, `validators`, `entropy`, `env_secrets`, `sigv4`, `canary`, `core`, `dlp_text`, `prompt_response`, `ratelimit`, `databudget`, `remediation`) | Phase 2 |
| Static Supply-Chain & Bundles | `internal/filescan`, `internal/skillscan`, `internal/signing`, `internal/rules` | Phase 2 |
| Network & MCP Mediation | `internal/proxy`, `internal/mcp` (`a2amethods`, `chains`, `jsonrpc`, `policy`, `tools`, `transport`), `internal/wsutil`, `internal/certgen`, `internal/shield`, `internal/media`, `internal/httpstream`, `internal/responseencoding`, `internal/reqpolicy`, `internal/decision`, `internal/blockreason`, `internal/redact`, `internal/audit`, `internal/session`, `internal/cli/runtime` | Phase 3 (Complete) |
| Enforcement & Isolation | `internal/enforce`, `internal/killswitch`, `internal/containment`, `internal/approval`, `internal/process` | Phase 4 (Complete) |
| Evidence & Flight Recorder | `internal/receipt`, `internal/flightrecorder`, `internal/evidence`, `internal/cli/evidence` | Phase 5 (Complete) |
| Remote Evidence | `internal/evidence/sink`, `internal/evidence/remote`, `internal/cli/evidence` (`sinks`, `delivery-status`) | Phase 6A (Complete) |
| Operations, Release & Hardening | `Dockerfile`, `deploy/`, `.github/workflows/`, telemetry exporters | Phase 6B–6E (Pending) |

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

## 5. Toolchain Requirement (`go 1.26` & `gobwas/ws v1.5.0`)

`go.mod` specifies `go 1.26.0` because `github.com/gobwas/ws v1.5.0` declares `go 1.26` in its upstream `go.mod`. Watchman retains `v1.5.0` intentionally over `v1.4.0` to preserve WebSocket handshake timeout binding (`Dialer.Timeout` across TLS/HTTP upgrade via `dialctx`), bounded pre-allocation (`internal/saferio`), `wsutil.MaxMessageSize`, stdlib `http.NewResponseController.Hijack()`, and elimination of `gobwas/pool`. Hosts running Go 1.25.4 with default `GOTOOLCHAIN=auto` resolve Go 1.26.0 automatically, whereas strictly offline `GOTOOLCHAIN=local` builds require Go `>= 1.26`.
