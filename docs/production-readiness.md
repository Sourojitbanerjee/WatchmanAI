# Production readiness — Stage 6F assessment

This page records the Stage 6F integration review. It separates what was
verified, what is implemented but not runtime-verified, and what is not
implemented. It is not a security score.

## Cross-stage integration map

```text
CLI (run/fetch/proxy/exec/evidence/telemetry/health)
  │  config.Load → strict YAML → Validate → Defaults
  ▼
enforce.Engine
  ├─ KillSwitch ──────┐  (global/agent/session, API, signal, sentinel)
  ├─ Containment ─────┤  precedence: KILL_SWITCH > CONTAIN > BLOCK >
  ├─ Approval ────────┤              REQUIRE_APPROVAL > WARN > ALLOW
  ├─ Sessions         │
  ├─ Scanner (DLP, SSRF, injection, destination policy)
  ├─ Audit log        │
  ├─ Telemetry ───────┘  metrics listener, exporter runners
  └─ RecordDecision
        ├─ receipt.FromDecision → Ed25519 signature
        ├─ flightrecorder.AppendReceipt (hash chain, fsync, lock)
        └─ remote.Forwarder.SubmitEntry
              ├─ per-sink persistent queue (0600 files, 0700 dirs)
              ├─ HTTPS/object-store/webhook sink (TLS, SSRF guard, ack)
              └─ retry/backoff, bounded depth, drain on shutdown

Deployment: Dockerfile (distroless, uid 65532) → compose.yaml
            → deploy/kubernetes (Deployment, NetworkPolicy, ClusterIP)
Release:    .github/workflows/release.yml → archives + SBOM + attestations
            + keyless cosign → draft release (manual gate only)
```

Critical execution path: request → transport parser → decision combine →
`Engine.Apply` → enforce → receipt → flight recorder append → remote submit →
response. A failure in telemetry or remote delivery must never skip Apply.

## Status by area

| Area | Status | Evidence |
|------|--------|----------|
| Security architecture | VERIFIED (design + tests) | Precedence engine, immutable floor, approval binding, kill switch, containment, SSRF/dial pinning tests |
| Enforcement reliability | VERIFIED (unit + race) | `internal/enforce` tests, cross-transport tests, race suite |
| Evidence integrity | VERIFIED (local) | Chain verification, tamper tests, signed checkpoints, `verify-release` regression |
| Remote persistence | PARTIALLY IMPLEMENTED | Delivery, ack, queue, retry and drain are tested; no real remote receiver, no object-lock support |
| Telemetry reliability | VERIFIED (unit + race) | Bounded queues, redaction, auth, cardinality tests; no live SIEM endpoint |
| Container security | IMPLEMENTED, NOT RUNTIME-VERIFIED | Distroless, non-root, read-only rootfs, dropped caps; no Docker daemon here |
| Kubernetes deployment | IMPLEMENTED, NOT RUNTIME-VERIFIED | Manifests pass kubeconform/strict checks; no cluster available |
| CI security | IMPLEMENTED, NOT RUNTIME-VERIFIED | actionlint clean, SHA pins, least privilege; not executed on GitHub |
| Supply-chain security | PARTIALLY IMPLEMENTED | Pins, checksums, SBOMs, provenance and signing workflows exist; keyless path not executed |
| Release verification | VERIFIED (local artifacts) | Checksums, SBOM structure, tamper rejection, strict fail-closed; signature/attestation verification not run |
| Operational readiness | PARTIALLY IMPLEMENTED | Health/readiness, metrics, logs, runbooks exist; no long-running soak test |
| Cross-platform support | VERIFIED (build) | 5 targets + js/wasm build; runtime tested on darwin/arm64 only |

## What was run in this stage

| Check | Result |
|-------|--------|
| `make tidy-check`, `source-header-check`, `fmt-check`, `check-toolchain`, `check-deploy` | pass |
| `make vet` | pass |
| `go test -count=1 ./...` | 58 packages pass |
| `go test -race -count=1 ./...` | 58 packages pass |
| 14 fuzz targets, 10 s each | pass |
| Cross builds (linux amd64/arm64, windows amd64, darwin amd64/arm64, js/wasm) | pass |
| `govulncheck v1.9.0` | no vulnerabilities |
| actionlint on all workflows | clean |
| kubeconform strict on 8 manifests | pass |
| `scripts/check-deployment-security.sh` | pass |
| Release build ×2 | identical checksums (archives and SBOMs reproducible) |
| `make verify-repro` | identical binary hashes |
| `verify-release.sh` checksums + SBOM | pass |
| Tampered archive | rejected, exit 1 |
| Wrong SBOM version / revision | rejected, exit 1 |
| `--strict` without cosign/gh | fails closed, exit 1 |
| New shutdown-drain test | pending queue drained within deadline |
| Existing failure-injection tests (remote unavailable, malformed ack, queue full, telemetry timeout, unwritable evidence, bad key, concurrent recorder) | pass |

Not run: GitHub-hosted workflows, keyless signature/attestation verification,
Docker image build and container SBOM, Kubernetes runtime, live SIEM/remote
receiver, disk-full simulation with a real full filesystem.

## Lifecycle test executed locally

A built binary ran on darwin/arm64 with a temporary configuration, a temporary
signed evidence directory, loopback fetch and forward proxy listeners, a
loopback metrics listener, and an authenticated admin API:

1. `health` reported ready; evidence storage and signing key passed.
2. An allowed fetch returned 200, and the proxy blocked a cloud metadata URL
   with `ssrf_metadata`.
3. Metrics returned 200 and showed decision, block, and evidence counters.
4. The kill switch activated through the authenticated API; the next fetch was
   blocked with `KILL_SWITCH`. Deactivation restored normal operation.
5. `evidence verify --require-signature` reported `VALID`, 6/6 events signed.
6. The process restarted on the same directory, continued the chain to 8 events,
   and verification stayed `VALID`.
7. A byte-level edit in a copied segment produced `INVALID` with a chain break
   and exit code 3.

Limits of this test: one host, loopback only, no remote sink (unit tests cover
remote delivery and the new drain path), and no container.

## Findings fixed in Stage 6F

| Severity | Finding | Fix |
|----------|---------|-----|
| HIGH | `deploy/kubernetes/configmap.yaml` and `deploy/docker/watchman.yaml.example` set `kill_switch.enabled: true`, so a fresh deployment started in global deny-all mode. | Examples now start with `enabled: false` and carry an explicit warning. |
| HIGH | `make fuzz-smoke` used process substitution (`< <(...)`), which fails under `/bin/sh` on a fresh checkout, so the documented smoke command and any consumer failed. | Rewritten as a POSIX `for` loop; all 14 targets now run. |
| MEDIUM | Shutdown did not deliver pending remote evidence within `drain_timeout_seconds`; `Close` only waited for in-flight deliveries. | `Forwarder.Close` now stops workers, waits for them, then makes a bounded synchronous drain pass. Undeliverable records remain durable and `Close` returns an error. New regression test covers the successful drain. |

No CRITICAL findings were confirmed. No security control was weakened.

## Production blockers

1. **No end-to-end run of the release workflow.** Provenance and keyless
   signatures are designed and statically checked but have never been produced
   or verified by a real GitHub run. Until that happens, no release can be
   called supply-chain verified.
2. **Runtime validation is single-host and single-node.** Stage 17 built and
   ran the image, Compose deployment, OCI/SBOM path, and Kubernetes manifests,
   but only on Docker Desktop (macOS arm64) and one kind node with kindnet and
   local-path storage. Multi-node clusters, other CNI plugins, Linux-host
   bind-mount ownership, real persistent-volume failure injection, IPv6 egress,
   and container signature/attestation verification remain unvalidated. See
   [phase17-deployment-validation-report.md](phase17-deployment-validation-report.md).
3. **Single-writer enforcement is operational, not a startup mutex.** The
   runtime permits a second cooperating process on the same local evidence
   volume and serializes each append with `flock`; deployments must keep
   `replicas: 1`, `Recreate`, and one ReadWriteOnce claim. There is no
   distributed lock for shared network volumes.
4. **No real remote evidence receiver test.** Delivery, acknowledgement, retry,
   and drain are covered with local TLS test servers. A production receiver
   contract test and retention/immutability configuration are still required.
5. **Keyless trust root is unexercised.** The documented `cosign` and `gh`
   verification commands have not been run against a real release. Local OCI
   archive, SBOM, metadata, and dependency inventory were not signed or attested.
6. **Docker Compose restart semantics need operator awareness.** `docker kill`
   is treated as a manual stop and does not trigger `unless-stopped`; process
   failure/SIGTERM does. Pre-created named volumes survive `docker compose down -v`.

Do not treat "tests pass" as proof of production readiness. The blockers above
are process and environment gaps, not unit-test gaps.

## Operational expectations

- Enforcement adds one inspection pass per request. Local benchmarks put
  decision handling in the microsecond-to-low-millisecond range for small
  payloads; large bodies are bounded by configured limits. These are local
  measurements, not capacity guarantees.
- Evidence appends are serialized per recorder and fsync by default. Throughput
  is disk-bound. Use `fsync_policy: checkpoint` only when the durability
  trade-off is understood.
- Remote delivery is asynchronous under `best_effort`. Under `fail_closed`,
  request latency includes retries; size `request_timeout_seconds` and
  `max_attempts` below caller timeouts.
- Telemetry queues are fixed-size. Overflow is counted and dropped; enforcement
  is unaffected.
