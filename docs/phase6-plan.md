# Phase 6 — Inspection Findings and Implementation Plan

Status: inspection complete, no Phase 6 code written yet.
Baseline: commit `3d5720d` (working tree clean), Go 1.26.0 darwin/arm64.

---

## 1. Verified repository state

Commands run during inspection:

| Check | Command | Result |
|---|---|---|
| Build | `go build ./...` | PASS (exit 0) |
| Vet | `go vet ./...` | PASS (exit 0) |
| Tests | `go test -count=1 ./...` | PASS (all 39 packages `ok`) |
| Format | `gofmt -l .` | 9 files unformatted (see finding F-1) |

The Phase 5 evidence stack (`internal/receipt`, `internal/flightrecorder`,
`internal/evidence`, `internal/cli/evidence`) exists and is wired into
`internal/enforce.Engine.RecordDecision`. Phase 1–5 behavior is intact.

## 2. What already exists (do not rewrite)

- `internal/receipt`: canonical `Receipt`, `CanonicalCoreBytes`, domain-separated
  `receipt_hash`, `Sign`/`VerifySignature` with `receipt-signing` purpose keys,
  strict decode via `jsonscan`, secret-safety validation.
- `internal/flightrecorder`: segmented append-only JSONL, `prev_entry_hash` /
  `prev_receipt_hash` chains, `manifest.json` pruning anchors,
  `checkpoints.jsonl` (optional Ed25519), `fsync_policy`, Unix `flock` + Windows
  `LockFileEx`, symlink/mode rejection, no silent repair.
- `internal/evidence`: offline `VerifyPath` / `VerifyBytes` with `VALID`,
  `INVALID`, `INCOMPLETE`, `UNTRUSTED`, `UNSUPPORTED`; `Export` to JSON/JSONL.
- `internal/enforce.Engine.RecordDecision`: applies `recording_policy` and
  `fail_policy` (`fail_closed` returns `blockreason.EvidenceFailure`).
- `internal/audit.Logger`: structured JSON/text audit events with redaction.
- `internal/config`: strict YAML (`KnownFields`), `EvidenceConfig` +
  legacy `FlightRecorder` reconciliation via `EffectiveEvidence()`,
  `validateEvidence` with range/format checks.
- CLI: `watchman evidence {record,verify,inspect,export,status}`,
  `watchman version`, `watchman check`, `watchman test`, `sandbox probe`.
- 12 existing fuzz targets (receipt, evidence, flightrecorder entry decode via
  receipt/evidence, mcp, scanner, normalize, destination, wsutil, media,
  session, enforce admin API, seedprotect).

## 3. Gaps that Phase 6 must close

| Area | State today |
|---|---|
| Remote evidence delivery | none. No sink interface, no queue, no retry, no idempotency. |
| Remote checkpoint publication | none (`checkpoints.jsonl` is local only). |
| Prometheus metrics | none. `kill_switch.metrics_exempt` exists but no metrics endpoint. |
| SIEM exporters | config types `emit.webhook`, `emit.syslog`, `emit.otlp` exist but are **dead config** — nothing reads them. |
| Container/deployment | no `Dockerfile`, `.dockerignore`, `deploy/`, `charts/` (docs reference them; they do not exist). |
| CI | no `.github/` at all. |
| Fuzz CI | none. |
| Dependency scanning | none (no `govulncheck`, `staticcheck`, `gitleaks`, Dependabot). |
| Release engineering | `Makefile` injects version/date/commit; no SBOM, no checksums, no signing, no provenance, no release workflow. |
| Diagnostics CLI | `watchman check`/`test`/`sandbox probe` only; no `diagnostics`, no `evidence sinks`, no `telemetry status`. |

## 4. Findings from inspection (to fix inside Phase 6 stages)

- **F-1 (LOW):** 9 Go files fail `gofmt -s`. Must be fixed before the
  `gofmt` CI gate is added: `internal/config/dlp_patterns.go`,
  `internal/destination/destination_test.go`, `internal/evidence/verify.go`,
  `internal/normalize/normalize.go`, `internal/scanner/decode.go`,
  `internal/scanner/dlp_test.go`, `internal/scanner/env_secrets.go`,
  `internal/scanner/prompt_response.go`, `internal/scanner/url.go`.
- **F-2 (MEDIUM):** `flightrecorder.Open` coerces `RetentionDays <= 0` and
  `MaxStorageBytes <= 0` to defaults, so the documented "0 = unlimited"
  behavior in `docs/flight-recorder.md` is not reachable from Go callers, and
  `config.validateEvidence` rejects `retention_days: 0`. Documented guarantee
  and code disagree. Decide one behavior, make docs and validation match.
- **F-3 (MEDIUM):** `emit.*` config blocks are accepted by the strict YAML
  loader but no code consumes them. Silent no-op configuration is a security
  footgun (operator believes telemetry ships). Phase 6B must wire them or
  reject them.
- **F-4 (INFORMATIONAL):** `docs/architecture.md` lists
  `Dockerfile`, `charts/`, `deploy/`, `.github/workflows/` as if present.
  They are absent. Documentation must not claim unbuilt infrastructure.
- **F-5 (INFORMATIONAL):** `README.md` says Phase 6 "planned"; it must be
  updated only after stages actually land and tests pass.
- **F-6 (INFORMATIONAL):** `flightrecorder.appendReceiptLocked` returns the
  entry with a checkpoint-write error, so a checkpoint failure after a
  successful durable append is reported as an append failure to callers under
  `fail_closed`. Preserve the entry but make the semantics explicit and tested;
  do not silently drop the checkpoint error.

## 5. Architecture decided for Phase 6

New packages (no change to existing package APIs beyond additive options):

```text
internal/evidence/sink      // Sink interface + local/flight-recorder adapter
internal/evidence/remote    // HTTP/object-store/webhook sinks, queue, retry, SSRF guard
internal/evidence/checkpoint// remote checkpoint publication records
internal/telemetry          // metrics registry, event model, exporter interface
internal/telemetry/export   // webhook, syslog, Splunk HEC, Elastic exporters
internal/cli/telemetry      // `watchman telemetry status`
internal/cli/evidenceext    // `watchman evidence sinks|delivery-status`
internal/diagnostics        // `watchman diagnostics`
```

Design rules:

1. **One receipt format.** Remote delivery serializes the existing
   `receipt.Receipt` / `flightrecorder.Entry` canonical bytes. No second schema.
2. **Local write is authoritative.** A sink failure can never mutate, truncate
   or reorder local segments. Remote records carry
   `sequence`, `entry_hash`, `receipt_hash`, `event_id`, `receipt_id` and
   signature metadata verbatim.
3. **Delivery is asynchronous and bounded.** Persistent queue directory with
   `0600`/`0700` modes, fixed max depth, drop-new-with-counter **or**
   `fail_closed` backpressure; both explicit.
4. **No trust in HTTP status.** A `200` moves a record to `delivered` only when
   the response body matches a strict acknowledgement schema (echo of
   idempotency key + record digest). Otherwise the record stays `pending` and
   is retried; exhaustion marks `failed` and raises a metric/event.
5. **SSRF guard before connect.** Reuse `internal/destination` normalization and
   the existing metadata/private CIDR floor; require `https` scheme, reject
   redirects to a different host/scheme, cap redirect count, and dial through a
   `net.Dialer.Control` check. No `InsecureSkipVerify` anywhere.
6. **Metrics with fixed label sets.** Only bounded enums (verdict, transport,
   exporter, status). No URL, session, agent, token or user values as labels.
7. **Exporters share one event model** (`telemetry.Event`) and one redaction
   pass (`internal/redact` + `receipt` secret-safety) before any serialization.
8. **Fail-safe precedence unchanged.** Kill switch and containment never wait on
   evidence delivery; `fail_closed` applies to protected operations only, and is
   documented as such.

## 6. Stage plan (each stage gated by tests + review)

### Stage 6A — Remote evidence persistence
- `sink.Sink` interface: `Name()`, `Deliver(ctx, Record) (Ack, error)`, `Close()`.
- Local sink adapter wrapping the existing recorder (no behavior change).
- `remote.HTTPSink` (generic receiver), `remote.WebhookSink`,
  `remote.ObjectStoreSink` (S3-compatible PUT with static SigV4 reuse from
  `internal/scanner/sigv4` if it fits; otherwise a minimal signer).
- Bounded disk-backed queue: `pending/`, `delivered/`, `failed/` with atomic
  rename, checksum sidecars, replay on restart, idempotency key =
  `sha256(receipt_hash || sink_id)`.
- Exponential backoff with jitter, max attempts, max age, per-sink timeouts,
  context cancellation, graceful `Close()` that drains within a deadline.
- Remote checkpoint publication + `Received`/`Published` anchor records.
- Delivery policies `best_effort` and `fail_closed`, documented guarantee table.
- CLI: `watchman evidence sinks`, `watchman evidence delivery-status`.
- Verification workflow: compare local `checkpoints.jsonl` against remote
  anchors; mismatched/rolled-back local chain reports `INVALID`.
- Tests: unavailable endpoint, auth failure, TLS failure, timeout, duplicate
  delivery, retry exhaustion, queue exhaustion, restart with pending events,
  malformed response, redirect to untrusted host, tampered remote evidence,
  local/remote chain mismatch, concurrent delivery, shutdown mid-delivery.

### Stage 6B — Metrics, telemetry, SIEM
- `internal/telemetry`: counter/gauge/histogram registry, text exposition
  format, bounded label sets, `/metrics` handler with optional bearer auth and
  bind-address restriction (loopback default).
- Wire counters at `enforce`, `proxy`, `mcp`, `evidence` boundaries (decisions,
  blocks, warnings, approvals, containments, kill-switch, inspection duration,
  evidence records, delivery failures, queue depth, active sessions, sink
  latency).
- Structured event model + JSON logger with level filter, correlation IDs
  (`request_id`, `agent_id` hashed, `session_id` hashed), redaction first.
- Exporters: webhook (HTTPS), syslog (RFC 5424 over TCP/TLS + local unix),
  Splunk HEC, Elastic `_bulk`. Shared queue/retry/dedupe via one exporter
  runner. Fix F-3: `emit.*` maps onto these exporters.
- CLI: `watchman telemetry status`.
- Tests: cardinality guard (unknown label values collapse to `other`), auth,
  redaction before export, dedupe, queue bounds, shutdown drain.

### Stage 6C — Container and deployment
- Multi-stage `Dockerfile` (`golang:1.26` builder → `distroless/static` or
  `scratch`), non-root UID, read-only root FS, explicit `/var/lib/watchman`
  and `/tmp` volumes, healthcheck against local `/healthz`, `STOPSIGNAL`,
  reproducible `-trimpath -buildvcs` inputs, no secrets.
- `.dockerignore`.
- `deploy/docker/docker-compose.yaml` (or `deploy/compose/`): watchman service,
  named evidence volume, optional telemetry env, resource limits, restart
  policy, metrics bound to loopback.
- `deploy/kubernetes/`: `Deployment`, `Service`, `ConfigMap`, `Secret`
  references, `PersistentVolumeClaim`, `ServiceAccount`, `SecurityContext`
  (non-root, `readOnlyRootFilesystem`, `drop: ALL`), probes, resources,
  `NetworkPolicy`, `PodDisruptionBudget`.
- Helm chart only if the manifest count justifies it — decided at that stage,
  with the decision recorded (default: skip, manifests + kustomize are enough).
- Docs: docker, kubernetes, key management, storage, upgrade, backup.

### Stage 6D — Continuous security testing
- Single CI platform: GitHub Actions (no existing CI found), `.github/workflows/`:
  `ci.yml` (gofmt, source headers, `go mod tidy` diff, vet, test, race,
  cross-build matrix, docker build), `static-analysis.yml` (staticcheck pinned,
  govulncheck), `secrets.yml` (gitleaks pinned + SARIF), `fuzz.yml`
  (PR quick pass 30s/target; nightly 10m/target, corpus + crash artifacts
  uploaded, non-zero exit on crash).
- `dependabot.yml` for Go modules and Actions.
- All tool versions pinned; exceptions documented in `docs/ci-security.md`.
- Fix F-1 first so the gofmt gate is green.

### Stage 6E — Release engineering
- `scripts/release/build.sh` (or Makefile targets) producing the 6 targets with
  stable names, `-trimpath`, `-buildvcs=true`, `SOURCE_DATE_EPOCH` support,
  version/commit/date ldflags, `sha256sums.txt`, and a verification script.
- SBOM via `syft` (SPDX JSON) or `go version -m` + module graph fallback when
  syft is unavailable; document which.
- Artifact signing with cosign (keyless in CI via OIDC, no stored credentials)
  and SLSA-style provenance JSON; document that receipt-signing keys and
  release-signing identity are separate.
- `docs/release-engineering.md` + `docs/release-checklist.md`,
  `SECURITY.md` (advisory process), versioning policy.
- No tag, push or publish.

### Stage 6F — Integration and hardening
- Re-run full suite, race, fuzz smoke, cross-builds.
- Security review across the 15 listed areas, findings classified
  CRITICAL/HIGH/MEDIUM/LOW/INFORMATIONAL, fixes applied before completion.
- `docs/phase6-security-review.md`, `docs/phase6-architecture.md`, plus the
  per-area docs (`remote-evidence.md`, `telemetry.md`, `siem-integrations.md`,
  `deployment-docker.md`, `deployment-kubernetes.md`, `ci-security.md`).
- Final report with implemented / partial / not implemented, tested /
  cross-compiled only / not runtime-tested, and `git status` summary.

## 7. Acceptance commands (to run at the end of every stage)

```bash
make tidy-check
make source-header-check
make vet
gofmt -l .
go test -race -count=1 ./...
```

Plus, at the end: cross-builds (linux/amd64, linux/arm64, windows/amd64,
darwin/amd64, darwin/arm64), JS/WASM build for supported packages, docker
build, `kubectl apply --dry-run=client` on every manifest, and release
artifact verification.

## 8. Explicit non-goals / deferred

- No hosted control plane, no fleet management, no OIDC dashboard.
- No vendor SDKs; Splunk/Elastic are implemented as thin HTTP protocol
  adapters over the shared exporter runner.
- No real release, tag, push or registry publish.
- No Windows runtime testing (cross-compile only, stated as such).

## 9. Stage 6C — container and deployment hardening (implemented)

- Multi-stage distroless `Dockerfile`, pinned builder and runtime images,
  static binary, non-root uid/gid 65532, read-only root filesystem support,
  SIGTERM stop signal, in-image `watchman health` healthcheck.
- `.dockerignore` excludes Git history, secrets, local configs, and artifacts.
- `compose.yaml` with read-only rootfs, dropped capabilities, no-new-privileges,
  memory/CPU/PID limits, loopback-only published ports, persistent evidence and
  queue volumes, and secret files under `./secrets`.
- `deploy/kubernetes/` manifests: namespace, token-less ServiceAccount,
  ConfigMap, two PVCs, single-replica Recreate Deployment with RuntimeDefault
  seccomp and probes, ClusterIP Service for the proxy only, default-deny
  NetworkPolicy, and a Secret template. Kustomize is the packaging entry point.
- `watchman health` liveness/readiness probe. Liveness ignores remote sinks;
  readiness reflects evidence writability, signing-key availability, and
  fail-closed queue capacity. No secret or absolute path is printed.
- Helm deferred: Kustomize covers the single-workload shape without a second
  templating layer (rationale in `docs/deployment-kubernetes.md`).
- Validation: `docker compose config`, `kubectl kustomize`, strict kubeconform
  schema validation, Go tests/race/vet/gofmt. Docker build and cluster rollout
  were not executed in the authoring environment and are reported as such.
