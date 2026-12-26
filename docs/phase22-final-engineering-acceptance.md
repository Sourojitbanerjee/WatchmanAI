# Stage 22 — Final Engineering Acceptance and Public Source Release Audit

- **Date:** 2026-12-26
- **Repository:** `github.com/Sourojitbanerjee/WatchmanAI`
- **Audited revision:** `0bd24d1827aee0be5fccc64da41748df40ab0420` (`main`)
- **Audit type:** Internal project-side source, test, deployment, and supply-chain audit. This is **not** an independent third-party security audit or certification.
- **Scope:** Audit of Stages 15–21 with actual source inspection, local test execution, prior-stage evidence, and read-only GitHub API checks.
- **Final decision:** **NOT READY**
- **Publication status:** No commit, tag, release, image push, package publication, or public announcement was made. The project owner retains final release authorization.

## 1. Executive summary

Watchman has substantial implemented and tested security controls. The current source passes the full Go test suite, the race suite, deployment static checks, module verification, and `govulncheck`. A GitHub-hosted CI run on the audited HEAD passed all 11 jobs, including tests, fuzz smoke, secret scanning, cross-builds, deployment configuration checks, and container build/smoke. R-01 and R-02 are real default limitations, but Phase 16 added tested opt-in mitigations and explicit inspection-scope evidence labels.

The repository is **not ready for its first public release**. The blockers are concrete and evidence-backed:

1. The source tree is not clean or frozen. There is no approved release commit or tag.
2. R-01 (direct child/unproxied network bypass) and R-02 (opaque HTTPS without TLS interception) remain high default risks. The owner decision block in `docs/security/phase-9.4-security-closure.md` is still blank.
3. Full release-artifact reproducibility fails. The five binaries and archives are reproducible, but all five SBOMs differ across `GOMODCACHE` paths, so checksums and the release manifest also differ.
4. No signed or attested release artifact exists. The release workflow has **0 runs**, there are 0 tags and 0 releases, and `verify-release.sh --strict` fails with a missing cosign bundle and ten attestation failures.
5. The strict verifier has identity and completeness gaps: it accepts `dirty_tree: true`, accepts an omitted checksum line, accepts `refs/heads/` workflow identities, and does not bind attestation verification to the expected signer workflow or source digest.
6. The container/OCI release gate is not verified on the current release path. Stage 17 validated Docker, Compose, and a single-node kind cluster on Linux arm64 at an older dirty revision. CI succeeded with a container build/smoke job on the current HEAD, but the release workflow's OCI archive, container SBOM, signatures, attestations, and registry-format checks have never run.
7. GitHub private vulnerability reporting is disabled. `main` is unprotected, repository rulesets are empty, and `SECURITY.md` still records an owner action.
8. Public documentation contains stale or contradictory claims. Examples include README Phase 7 status, full-artifact SBOM determinism, Docker tag-pinning statements, and the Kubernetes single-writer lock behavior.
9. Windows runtime behavior (T-14), privileged Linux `CLONE_NEWNET` denial, and macOS amd64 runtime remain unverified. Source review also finds a Windows Job Object post-start race and an unsupported graceful `os.Interrupt` path.

These blockers prevent a **READY** or **READY WITH DOCUMENTED LIMITATIONS** decision. Documented limitations do not substitute for missing owner acceptance, a clean source revision, artifact authenticity, or an executed release workflow.

## 2. Audit evidence and method

Actual source was inspected for the network proxy, MCP transports and listener, process supervisors, secure file reads, enforcement engine, kill switch, flight recorder, receipts, offline verification, and release scripts. Prior-stage reports were read as records, not treated as proof without checking current source or live state.

Evidence levels are kept separate:

- **Local test evidence:** commands run in this Stage 22 audit on the current worktree.
- **Hosted CI evidence:** GitHub Actions run metadata read through the public GitHub API on 2026-12-26 for the audited HEAD. Job names and conclusions were checked; raw logs were not downloaded.
- **Deployment evidence:** Stage 17 Docker/Compose/kind execution on controlled local infrastructure and CI container smoke. There is no production deployment.
- **Stage 21 artifact evidence:** clean-clone build and verification results recorded in [phase21-release-engineering-report.md](phase21-release-engineering-report.md). Those validation artifacts were unsigned, used version `21.0.0-test`, and were deleted after Stage 21.

Current git state before this report was added:

- `HEAD` = `0bd24d1827aee0be5fccc64da41748df40ab0420`, branch `main`.
- Local and remote tags: none.
- Dirty worktree: 7 modified tracked files (`.gitleaks.toml`, `docs/ci-security.md`, `docs/first-release-execution-plan.md`, `docs/known-limitations.md`, `docs/launch-readiness-audit.md`, `docs/platform-support.md`, `docs/public-launch-materials.md`) and 3 untracked prior-stage reports (`phase19`, `phase20`, `phase21`).
- This report adds one more untracked file.

## 3. Part A — Security acceptance

### 3.1 Security findings

| ID | Severity | Status | Finding | Evidence |
|---|---|---|---|---|
| F22-01 / R-01 | **High** | **Open owner decision** | The default `sandbox.network_mode: inherit` permits supervised MCP stdio children and `watchman exec` children to open direct sockets. Those connections bypass SSRF, DLP, prompt, policy, and approval mediation. | `internal/config/defaults.go:217`; `internal/process/phase16_network_test.go`; `internal/process/supervisor_darwin.go`, `supervisor_linux.go`, `supervisor_windows.go`; `docs/known-limitations.md`; `docs/phase16-security-remediation-report.md` |
| F22-02 / R-02 | **High** | **Open owner decision** | The default `tls_interception.enabled: false` makes CONNECT an opaque tunnel. Watchman checks destination, port, and optional SNI only. Encrypted payload DLP and prompt inspection do not run. | `internal/config/defaults.go`; `internal/proxy/forward.go`; `internal/proxy/phase16_adversarial_test.go`; `docs/known-limitations.md` |
| F22-03 | **Medium** | Open | Strict verification and identity binding are incomplete. Values `dirty_tree: true` and a removed checksum line can pass non-strict verification. The cosign regex accepts `refs/(tags|heads)/.*`. The verifier does not bind GitHub attestations to the expected signer workflow or source digest. | `scripts/verify-release.sh`; `docs/phase21-release-engineering-report.md` sections 4 and 9 |
| F22-04 | **Medium** | Open | Full release-artifact reproducibility fails. `cyclonedx-gomod` embeds its own binary hashes, which change with `GOMODCACHE`. SBOMs, `checksums.txt`, and the release manifest are not reproducible across caches or machines. | Stage 21 clean-build A/B results; `scripts/release-build.sh` |
| F22-05 | **Medium** | Open / unverified | Process isolation has platform gaps. Windows assigns the Job Object only after `cmd.Start`, leaving a child-spawn window, and uses `os.Interrupt`, which Go does not support for Windows child processes. Linux applies rlimits after start. T-14 and the privileged Linux `CLONE_NEWNET` path are unverified. | `internal/process/supervisor.go:205`; `supervisor_windows.go:98,141`; `supervisor_linux.go:82`; `docs/platform-support.md`; Stage 19 report |
| F22-06 | **Low–Medium** | Open | Remote evidence `fail_closed` correctly blocks the operation when remote delivery fails, but the local signed receipt is appended first with the pre-failure ALLOW/allowed outcome. The failed operation is blocked without a matching local blocked receipt. This is an audit-fidelity defect, not a fail-open bypass. | `internal/enforce/engine.go:758-803`; `internal/proxy/forward.go`; `internal/mcp/inspect.go` |
| F22-07 | **Low** | Open | Public documentation has stale claims. See section 8. | `README.md:269`; `docs/known-limitations.md:132-133`; `docs/reproducible-builds.md:65-68,87`; `docs/sbom-and-provenance.md:15`; `docs/release-engineering.md:129` |
| F22-08 | **Medium** | Open | Repository security settings are incomplete. GitHub private vulnerability reporting is disabled, `main` is unprotected, and rulesets are empty. `CODEOWNERS` is not enforced. | GitHub API checks on 2026-12-26; `SECURITY.md`; `docs/phase20-repository-governance-report.md` |
| F22-09 | **Low** | Open | `github.com/gobwas/ws@v1.5.0` has module-level advisory `GO-2026-7150`, fixed in `v1.6.0`. No scanned code path calls the affected symbols. | `govulncheck@v1.9.0 -show verbose` on 2026-12-26 |
| F22-10 | **Informational** | Open traceability gap | No dedicated Stage 18 integration/reliability report exists in `docs/`. Integration coverage exists in `internal/integration/phase11_2_e2e_test.go` and a Phase 18 MCP test, but there is no standalone Stage 18 acceptance record. | `docs/` inventory; `internal/integration/phase11_2_e2e_test.go`; `internal/mcp/phase9_3_adversarial_test.go:62` |

### 3.2 R-01 — direct network bypass

**Verified real by default.** `sandbox.network_mode` defaults to `inherit`. MCP stdio children and `watchman exec` children can open direct TCP/UDP/DNS sockets. Proxy environment variables are advisory only. Unproxied host processes are outside Watchman's boundary.

**Verified mitigation when configured.** `sandbox.network_mode: deny` requires `sandbox.enabled: true` and adds OS enforcement:

- macOS Seatbelt profile adds `(deny network*)` and fails closed if `sandbox-exec` is unavailable.
- Linux adds `CLONE_NEWNET` and fails closed when the namespace cannot be created.
- Windows, other Unix variants, and WebAssembly return `ErrUnsupported` and fail closed.

Deny mode blocks all child network access, including loopback, DNS, and the Watchman proxy. It does not cover unproxied processes outside supervision.

**Current test evidence.** `TestPhase16DirectChildNetworkBypassAndDenyMode` passed on this macOS arm64 host. It starts a helper process that connects directly under `inherit` and verifies denial under `deny`. Stage 19 also ran the live macOS Seatbelt deny check. Linux has only the unprivileged fail-closed path tested; the root/`CAP_SYS_ADMIN` success path is unverified. Windows T-14 is unverified.

**Owner acceptance:** blank. This remains a release condition, not an accepted risk.

### 3.3 R-02 — opaque HTTPS traffic

**Verified real by default.** CONNECT with TLS interception disabled relays bytes after destination/port and optional SNI checks. Payload DLP and prompt inspection are unavailable. A test sends a secret-like string (`AKIAIOSFODNN7EXAMPLE-inside-opaque-tls`) through the tunnel and confirms that it passes unchanged.

**Verified technical containment.** CONNECT decisions set `inspection_scope` and `payload_inspection` metadata, and the 200 response carries `X-Watchman-Inspection-Scope`. The signed receipt summary includes the inspection marker because the receipt schema has no metadata map. Opaque tunnels are labeled `opaque_connect` or `opaque_passthrough` with `payload_inspection=unavailable`.

**Verified fail-closed boundaries when interception is enabled:**

- Missing CA cache blocks CONNECT with `tls_handshake_failed`; no tunnel is established.
- Malformed or non-TLS client handshake is blocked with `tls_handshake_failed`; the test confirms zero upstream accepts.
- Untrusted upstream certificate is blocked with HTTP 502 and `tls_validation_failed`; the upstream handler does not run.
- Unsafe hot reload changes to interception settings are rejected and require restart.

**Unverified or residual:** real local-CA trust-store deployment, certificate rotation, passthrough-domain operational testing, and production TLS endpoints. Payload inspection still does not exist when interception is off or a domain is in `passthrough_domains`. Owner acceptance is blank.

### 3.4 MCP SSRF and listener controls

**Verified in source and tests:**

- `internal/network` validates every DNS answer, fails closed on mixed prohibited answers, rejects malformed and legacy numeric hosts, and pins validated IP addresses. `PinnedDialer` uses a `Control` check that rejects a peer IP different from the validated candidates.
- The proxy dialer uses scan-time IP snapshots and re-validates the exact peer with `scanner.ValidateDialTarget` immediately before connect. Fetch redirects update the snapshot holder per hop, block HTTPS-to-HTTP downgrade, block userinfo, and drop credentials across origins.
- MCP default safe dialers block metadata, link-local, IPv4-mapped metadata, multicast, unspecified, and zone addresses. Test coverage exists for the default dialer, HTTP/SSE client, WebSocket client, and MCP HTTP handler.
- The MCP HTTP listener requires a loopback bind or a bearer token file for non-loopback binds. It rejects unapproved `Host` headers and cross-origin browser requests unless origins are configured. Bearer comparison uses SHA-256 and constant-time compare.
- The MCP HTTP handler and bridge disable environment proxies, disable redirect following, and use the safe dialer.

**Documented residual (L-06):** the default MCP transport policy sets `AddressPolicy{AllowPrivate: true}` so local/private MCP servers work. The non-overridable metadata/link-local floor remains active. Operators who do not want private MCP upstreams must enforce that at the network layer or scan the upstream before startup.

**Loopback access:** a loopback MCP HTTP listener without a bearer token accepts requests from local processes. This is documented and is not a remote authentication boundary.

### 3.5 Filesystem race conditions

**Verified in source and tests:**

- `securefile.Read` uses `Lstat`, symlink rejection, non-blocking `O_NOFOLLOW` open, permission checks, and `os.SameFile` inode checks before and after reading.
- Config loading `readStableRegularFile` checks ownership and mode, rejects symlinks, opens with the protected opener, compares `SameFile`, reads a bounded body, and rechecks the path.
- Evidence verification rejects symlinked paths and uses bounded reads.

Phase 16 tests perform real repeated path swaps between regular files and symlinks for securefile reads, config reads, and standalone receipt verification. They pass under the race-enabled suite. `TestPhase16T09EvidenceVerifySymlinkSwapRace` verifies that a decoy receipt is never authenticated through a swapped symlink.

**Limit:** Windows symlink, ACL, and LockFileEx behavior remains unverified (T-14). Unix tests do not prove Windows filesystem behavior.

### 3.6 Process isolation

**Implemented controls:** workspace validation, environment sanitization, process-group teardown, Linux `PR_SET_PDEATHSIG` and `prlimit64`, macOS Seatbelt profiles, Windows Job Objects (`KILL_ON_JOB_CLOSE`, optional memory limit), and opt-in network deny as described above.

**Source-level gaps:**

- Windows assigns the Job Object in `applyPostStartPlatformLimits` after `cmd.Start`. A child can spawn processes or allocate resources in that window.
- Windows `signalPlatformGraceful` calls `cmd.Process.Signal(os.Interrupt)`. Go's Windows `Process.Signal` does not support `os.Interrupt`, so graceful child termination is not effective; forced Job Object termination runs later.
- Linux rlimits are applied by PID after start. A child can act before the limits are applied.
- Landlock, seccomp, and user namespaces are not applied by Watchman. The project documents this limitation.

These are not demonstrated privilege-escalation bypasses on this host, but they are real process-isolation weaknesses and a reason that Windows runtime claims cannot be approved without T-14.

### 3.7 Kill-switch enforcement

**Verified in source and tests:**

- `Engine.Apply` enforces precedence `KILL_SWITCH > CONTAIN > BLOCK > REQUIRE_APPROVAL > WARN > ALLOW`.
- Unknown verdicts and inconsistent `Allowed=false` ALLOW claims fail closed.
- Approval authorization rechecks kill switch and containment immediately before returning approval.
- Global, agent, and session kills are evaluated. Active connections are registered and closed through `ConnRegistry`.
- Tests cover active CONNECT tunnel close, active proxy SSE cancellation with evidence, active WebSocket cancellation with evidence, and active MCP HTTP SSE cancellation with evidence.
- Proxied destination URLs do not receive health/metrics/admin endpoint exemptions. Scoped kills are not bypassed by emergency client-IP rules.

No tested kill-switch path was found to fail open. Active streams that were already partially forwarded record `stream_cancelled=true` and `partial_forwarded=true` with outcome `execution_failed`.

### 3.8 Evidence integrity and fail-open behavior

**Verified in source and tests:**

- Receipts use canonical JSON, domain-separated SHA-256 hashing, domain-separated Ed25519 signatures, purpose-bound keys, strict JSON decoding, redaction before signing, and fail-closed secret-leak checks.
- The flight recorder appends sequence-numbered entries bound to `prev_entry_hash` and `prev_receipt_hash`, validates the existing chain on open, rejects truncated tails, gaps, unexpected files, unsafe permissions, and symlinks, and supports signed checkpoints and retention manifests.
- Offline verification separates `ChainIntact` from `AuthenticityVerified`, distinguishes `VALID`, `INVALID`, `INCOMPLETE`, `UNTRUSTED`, and `UNSUPPORTED`, and rejects tampered verdicts.
- The default evidence fail policy is `fail_closed`. Tests show storage write/sync failures and remote fail-closed delivery failures block protected operations. Emergency `KILL_SWITCH` and `CONTAIN` still take precedence over a remote evidence failure.
- The proxy and MCP paths block allowed operations when durable evidence persistence fails.

**Audit-fidelity finding F22-06:** `Engine.RecordDecision` appends the local receipt before submitting to the remote forwarder. If remote `fail_closed` submission fails, it returns an error and callers block the operation. The already-written local receipt keeps the pre-failure ALLOW/allowed result. No later blocked receipt is written for that failed operation. This blocks the traffic but leaves the local chain describing an operation as allowed/executed that was actually rejected with `evidence_failure`. The caller path should record the final blocked outcome or mark the entry as pending/failed consistently.

**Schema limit:** the signed receipt schema has no metadata map. Streaming and inspection-scope markers are encoded as text markers in the signed `reason` field. This preserves some information but is weaker than structured fields. Remote delivery proves transmission/acknowledgement only; receiver retention and immutability are not proven.

### 3.9 Fail-open summary

No fail-open bypass was confirmed in the tested default paths. The defaults still bypass mediation for direct child/unproxied sockets (R-01) and opaque CONNECT payloads (R-02); those are architectural/configuration boundaries, not fail-open implementation bugs. Explicit `evidence.fail_policy: warn` intentionally weakens audit durability and is documented. `enforce: false` downgrades only mutable blocks; immutable safety-floor blocks remain denied.

## 4. Part B — Implementation acceptance

Source inspection confirms that the main controls are implemented, not only documented. The tests exercise real behavior rather than only asserting mock calls:

- Real filesystem symlink swap races on config, securefile, and receipt verification.
- Real subprocess TCP connection under `inherit` and denial under `deny`.
- Real TLS handshake and upstream certificate validation failure paths with upstream accept/handler checks.
- Real active CONNECT/SSE/WebSocket/MCP SSE connection teardown.
- Real loopback upstreams with the real scanner, engine, proxy, inspector, flight recorder, and evidence verifier in integration tests.
- Real DNS/address validation and metadata SSRF checks across MCP transports.

**Acceptance:** the implemented controls are acceptable as a tested local implementation baseline. They are not sufficient for release because the open architectural risks, unverified platforms, evidence-fidelity issue, and release/container/supply-chain gates remain.

**Stage 18 traceability:** no dedicated Stage 18 report is present. The integration suite (`internal/integration/phase11_2_e2e_test.go`) contains eight named `TestPhase112...` workflows using real components and local loopback fixtures. The current full test and race suites pass. Stage 17 records Docker/Compose/kind failure and restart behavior. This is not a standalone Stage 18 reliability acceptance record, so the project should add one before claiming a completed Stage 18 gate.

## 5. Remaining risks

| Risk | Severity | Current treatment needed before release |
|---|---|---|
| R-01 direct child/unproxied bypass | High | Owner acceptance with enforceable isolation guardrails, or architectural work. Do not present default `inherit` as mediation. |
| R-02 opaque HTTPS without interception | High | Owner acceptance with TLS interception/egress-gateway guardrails, or mandatory interception architecture. Keep labels in release notes. |
| Windows process/filesystem runtime (T-14) | Medium–High | Run process, Job Object, ACL, symlink, and network-deny tests on a native Windows runner; fix post-start Job Object race and graceful signal if required. |
| Linux privileged `CLONE_NEWNET` path | Medium | Test with required privilege in a controlled Linux environment; keep fail-closed behavior documented. |
| macOS amd64 runtime | Medium | Test on Intel hardware or documented emulation; compile-only is not runtime validation. |
| MCP private upstream policy (L-06) | Low | Documented. Operators must restrict private upstream reachability where needed. |
| Fail-closed remote evidence receipt mismatch | Low–Medium | Fix receipt finalization/outcome so blocked operations do not leave an ALLOW receipt only. |
| Streaming/IP inspection metadata in receipt reason text | Low | Accept with documented schema limit, or extend receipt schema with validated structured metadata. |
| Remote evidence retention | Low–Medium | Receiver responsibility. Use remote sink retention/object lock controls; Watchman cannot prove them. |
| Prompt/DLP heuristic misses | Medium | Documented. Pattern detection cannot guarantee complete detection. |
| Single-writer deployment | Medium | Keep `replicas: 1`, `Recreate`, and RWO. Per-write `flock` serializes writes; a second process can start. |
| Dependency advisory `GO-2026-7150` | Low | Upgrade `gobwas/ws` to `>=v1.6.0` and rerun checks, or record a reviewed acceptance. |

## 6. Test evidence

### 6.1 Stage 22 local checks

Environment: macOS 27.3 arm64 (Darwin 27.3.0), Go `go1.26.12 darwin/arm64`.

| Check | Result |
|---|---|
| `go test -count=1 ./...` | **Pass** (exit 0, all packages with tests passed; `internal/cli/telemetry` has no test files) |
| `make security-assurance` | **Pass** (exit 0: toolchain, source headers, deployment security, drift, `go vet`, and full `go test -race -count=1 ./...`) |
| `go test -count=1 -v -run '^TestPhase16DirectChildNetworkBypassAndDenyMode$' ./internal/process` | **Pass** (inherit connected; deny failed closed) |
| `go test -list 'TestPhase112' ./internal/integration` | **Pass** (eight integration tests present) |
| `GOTOOLCHAIN=go1.26.12 go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -show verbose ./...` | **Pass** (exit 0; 0 called/package vulnerabilities; 1 module-level advisory `GO-2026-7150`) |
| `go mod verify` | **Pass** (`all modules verified`) |
| `go mod tidy -diff` | **Pass** (no diff) |
| `gofmt -l .` | **Pass** (no output) |
| `./scripts/check-deployment-security.sh` | **Pass** (`deployment-security: OK`) |
| `docker info` | **Unavailable** (exit 1; daemon not running) |
| `kubectl config current-context` | **Unavailable** (no context configured) |
| Tool availability | `gh`, `cosign`, `gitleaks`, `staticcheck`, `actionlint` absent; `kubectl` present |

These are local checks. They do not prove production behavior or independent assurance.

### 6.2 Hosted CI checks (GitHub API, 2026-12-26)

Public GitHub API results for the audited HEAD `0bd24d1827aee0be5fccc64da41748df40ab0420`:

- CI workflow total runs: 18. Latest run `51535558811` at the audited HEAD completed **success** for a push on 2026-12-24T07:24:38Z. All 11 jobs completed success: Dependency and secret scan; Validate; Container build and smoke; Build windows/amd64; Build linux/amd64; Deployment configuration; Fuzz smoke; Test; Build darwin/amd64; Build linux/arm64; Build darwin/arm64.
- Continuous Security Assurance: 5 total runs. Latest run `51776702751` at the audited HEAD completed success on 2026-12-25T11:18:33Z.
- Scheduled fuzzing: 11 total runs. Latest run `51765739509` at the audited HEAD completed success on 2026-12-25T09:49:48Z.
- Release workflow: **0 total runs**.
- Releases: **0**. Tags: **0**. Rulesets: **0**. `main` protection: `protected: false`. Private vulnerability reporting: `enabled: false`.

The CI run shows hosted Ubuntu amd64 tests, race tests, secret scanning, fuzz smoke, deployment configuration validation, and container smoke succeeded. Cross-build jobs show compilation for the five targets. Hosted CI does not run a Windows runtime, macOS runtime, live Kubernetes cluster, container registry publication, or release signing/attestation.

### 6.3 Prior-stage test evidence used

- Stage 17: Docker standalone, Docker Compose, and single-node kind runtime validation; disk-full tmpfs fail-closed; restart/pod replacement; NetworkPolicy ingress/egress; PVC persistence; probes; secret failures. Performed at older dirty revision `3dd9de7...`, not current HEAD.
- Stage 19: native macOS arm64 26/26, native Linux arm64 VM 26/26, Linux amd64 under QEMU emulation 26/26, macOS amd64 and Windows amd64 compiled only, `js/wasm` compiled only.
- Stage 21: clean-clone binary/archive reproducibility pass for all five targets; full-artifact reproducibility fail due SBOM tool self-hashes; tamper rejection and strict verification fail-closed checks.
- Stage 20: local Gitleaks and actionlint pass on the earlier tree; repository settings checked; owner governance actions left open.

## 7. Platform support assessment

| Platform | Current status | Gaps / limitations |
|---|---|---|
| macOS arm64 | **Local runtime tested**, including CI? No macOS runtime CI job | Stage 19 native 26/26 checks; Stage 22 local tests and Seatbelt R-01 test; release binaries not code-signed/notarized; T-14 irrelevant here; macOS amd64 separate |
| macOS amd64 | **Compile only** | No Rosetta/Intel runtime in Stage 19; no macOS runtime CI job |
| Linux amd64 | **CI tested locally/hosted**, plus QEMU local runtime in Stage 19 | CI Test job and Container build/smoke run on Ubuntu amd64; Stage 19 local runtime used QEMU user-mode, not native hardware; Kubernetes live cluster tested on arm64 only; Linux root `CLONE_NEWNET` path unverified |
| Linux arm64 | **Local VM runtime tested** | 26/26 on Ubuntu 25.10 arm64 VM; no native arm64 CI test job; Stage 17 Docker/Compose/kind ran on arm64 |
| Windows amd64 | **Compile only** | T-14 open: no native Windows runtime for Job Objects, ACL/mode behavior, symlinks, LockFileEx, or network-deny fail-closed; graceful `os.Interrupt` path unsupported in source; Authenticode/installer/service absent |
| js/wasm | **Compile only, not a release artifact** | Subprocesses unsupported; file modes not enforced |

Platform acceptance: macOS arm64 and Linux arm64 have credible local runtime evidence. Linux amd64 has hosted CI test/container evidence and QEMU local runtime. Windows amd64 and macOS amd64 cannot be described as runtime-supported without qualification. The release notes and platform support page must state this accurately.

## 8. Part C — Deployment acceptance

### Implemented

- Distroless non-root Docker image (`65532:65532`), read-only rootfs support, dropped capabilities, no-new-privileges, healthcheck, and digest-pinned builder/runtime base images in `Dockerfile`.
- Compose configuration with loopback-published ports, read-only rootfs, capability drop, resource limits, persistent volumes, and healthcheck.
- Kubernetes single-replica `Recreate` Deployment, non-root main container, `RuntimeDefault` seccomp, read-only rootfs, dropped capabilities, no service-account token, init container with only `CAP_CHOWN`, ClusterIP Service, PVCs, probes, and default-deny NetworkPolicy.
- CI container build/smoke and deployment configuration jobs.
- Release workflow definitions for multi-arch OCI archive, container SBOM, metadata, digest file, attestation, and keyless signing.

### Tested locally

- Stage 17 ran Docker standalone, Compose, and a live single-node kind cluster (Kubernetes v1.38.0, kindnet, local-path storage) on Linux arm64 hosts.
- Verified: non-root UID, read-only rootfs, capability drop, health/readiness, token-protected admin/metrics, signed evidence `VALID`, graceful stop and restart, SIGKILL recovery, evidence permission rejection, missing config/secret failures, invalid signing key failure, disk-full tmpfs fail-closed `evidence_failure`, Compose volume persistence, pod replacement on same PVCs, probe behavior, NetworkPolicy allow/deny for controlled namespaces, and init container fixes.
- Important observed caveat: a second pod on the same evidence/queue PVCs **started successfully and wrote**; the runtime lock is per-write `flock`, not a lifetime-exclusive lock. The manifest relies on `replicas: 1`, `Recreate`, and RWO.
- Stage 17 container artifacts (OCI archive, SBOM, metadata, digest file) were built at older dirty revision `3dd9de7...` and were unsigned/unattested.

### Tested in CI

- Latest CI run on audited HEAD: all jobs succeeded, including `Test`, `Container build and smoke`, `Deployment configuration`, `Dependency and secret scan`, `Fuzz smoke`, and all five cross-build jobs.
- CI docs state Kubernetes manifests are schema/static-validated, not deployed to a cluster. CI has no Windows/macOS runtime, live Kubernetes cluster, registry push, or release signing.

### Tested in actual deployment

- **None.** No staging or production deployment evidence exists. Stage 17 local Docker/Compose/kind validation is not a production deployment.

### Not verified

- Current-HEAD release workflow container job: OCI archive, container SBOM, digest metadata, attestations, keyless signature, post-signing strict verification.
- Current-HEAD local Docker/Compose/kind runtime (Docker daemon unavailable in Stage 22).
- Live Kubernetes on Linux amd64, multi-node clusters, other CNI plugins, other storage drivers, real PV failure injection, IPv6 egress, FQDN egress, host bind-mount ownership on a native Linux host.
- Production TLS termination, real local-CA trust-store deployment, remote evidence SIEM/sink, secret scanning/push protection, registry publication and digest verification.
- Windows container/runtime, macOS amd64 runtime.

### Deployment assessment conclusion

The deployment assets and Stage 17 local runtime validation are useful and substantive. They do not satisfy the release gate for the current HEAD, because the release-workflow OCI path is unexecuted and unsigned, the current-head runtime was not rerun, and production deployment evidence does not exist. Do not describe the project as production-ready or deployment-verified on the current release artifacts.

## 9. Part D — Supply-chain acceptance

### 9.1 Clean source revision

**FAIL.** `HEAD` is `0bd24d1827aee0be5fccc64da41748df40ab0420` on `main`, but the worktree is dirty. Before this report there were 10 modified/untracked entries; adding this report makes 11. There are no local or remote tags and no releases. `release-build.sh` rejects a dirty tree unless `ALLOW_DIRTY=1` is used. No owner-approved frozen release commit exists.

### 9.2 Build integrity and reproducibility

- **Binary reproducibility:** PASS in Stage 21 for all five targets via `check-reproducibility.sh` and two clean builds; all five archives were byte-identical.
- **Full release-artifact reproducibility:** **FAIL.** All five SBOMs differed only in `metadata.tools[0].hashes`. The tool binary hash changed with `GOMODCACHE` (`d44be9f5...` versus `9b936153...`; `-trimpath` did not normalize it). Consequently `checksums.txt` and the release manifest differed. This is a mandatory gate failure.
- **Current Stage 22:** no full build was rerun because Docker and signing tools are unavailable and the release tree is dirty. The unchanged scripts and clean-clone evidence from Stage 21 apply to the same HEAD.

### 9.3 SBOM

- CycloneDX 1.6 JSON per platform; 7 components on Unix, 8 on Windows (adds `mousetrap`); module versions match the linked runtime modules and dependency inventory.
- License evidence exists for every component (2 MIT, 2 Apache-2.0, 3 BSD-3-Clause on Unix; Windows adds Apache-2.0). This is tool-detected evidence, not a legal review.
- SBOM structure, dependency graph, version, and source revision checks passed. Validation is structural, not full CycloneDX schema validation, vulnerability scanning, or a security audit.
- SBOMs contain no `vulnerabilities` field.
- SBOM determinism claim is false under separate module cache paths (F22-04).
- Container SBOM from Stage 17 is historical and unsigned; release-workflow `syft` SBOM has never run.

### 9.4 Signatures and attestations

- **Cosign signature:** NOT PRESENT / NOT VERIFIED. No checksum bundle exists. Local artifacts were unsigned. The release workflow's keyless cosign signing step has never run. The workflow does not pin the installed cosign release input.
- **GitHub attestation/provenance:** NOT PRESENT / NOT VERIFIED. GitHub API shows 0 releases, 0 tags, and 0 release-workflow runs. No artifact attestation exists. Local `gh` is unauthenticated/absent. The manual instructions use `--repo` without pinning signer workflow/source digest.
- No artifact may be described as signed or attested.

### 9.5 Strict verification

Stage 21 ran `verify-release.sh --strict` against unsigned test build A:

- Result: **exit 1**, missing `checksums.txt.bundle`, plus 10 attestation failures (5 archives + 5 SBOMs).
- Non-strict untampered verification passed.
- Tampered archive, SBOM, manifest, dependency inventory, and build-info were rejected.
- Gaps confirmed: `dirty_tree: true` with recomputed checksums passed non-strict; removing one SBOM checksum line passed non-strict; cosign regex accepts `refs/(tags|heads)/.*`; attestation verification is not bound to expected signer workflow or source digest.
- `docs/artifact-verification.md` does not document the unlisted-file/dirty-tree verifier gaps.

### 9.6 Dependency status

- `go mod verify`: pass.
- `govulncheck@v1.9.0 -show verbose`: exit 0; **0 vulnerabilities called**, 0 package-level findings, **1 module-level advisory** `GO-2026-7150` in `github.com/gobwas/ws@v1.5.0`, fixed in `v1.6.0`. The scan does not cover container base images or SBOM completeness.
- Required disposition: upgrade to a fixed version and rerun checks, or record an explicit reviewed risk acceptance before release. The advisory is direct-dependency module-level, even though current scanned symbols are not called.

### 9.7 Release workflow gaps

- Release workflow has never run. Its `source`, `build`, `container`, and `draft-release` jobs are statically reviewed only.
- The `source` job does not itself run Gitleaks or the full security-assurance suite; it relies on separate CI/rulesets.
- Container job lacks post-signing strict verification and container smoke; `draft-release` downloads only the binary release bundle and excludes container artifacts.
- Draft notes use `gh release create --generate-notes`, not the prepared launch/limitations notes.
- Cosign version is not pinned in the workflow.
- Release tags are unprotected (0 rulesets), while `workflow_dispatch` can run from a branch ref and the verifier accepts branch identities.

**Supply-chain acceptance:** **FAIL / NOT ACCEPTABLE FOR RELEASE.**

## 10. Part E — Documentation acceptance

### What is accurate

- `README.md` states that Watchman is pre-release, that no versioned release or binary artifacts exist, and that it does not claim complete host compromise prevention. It explicitly says starting the proxy does not intercept every process/network request.
- R-01 and R-02 default limitations, TLS interception requirements, pattern-based detection limits, streaming bounds, Windows/Linux/container limitations, single-use approvals, and remote retention limits are visible in README and public docs.
- `docs/security-review/README.md` clearly states that no independent audit has been performed and that all security reports are project-authored internal work. README Phase 12 says the same. Phase 8.10 was retitled to remove independent-audit wording. No unsupported independent audit or certification claim was found.
- `SECURITY.md` is honest about the missing private reporting channel and records the required owner action. It does not claim a guaranteed response or an audit.
- Known-limitations documentation covers R-01, R-02, L-06, fail policy, Windows T-14, Linux privilege requirements, and remote evidence limits.

### Documentation defects (F22-07)

| Document | Current claim | Evidence / required correction |
|---|---|---|
| `README.md:269` | Phase 7 status: “Implemented; see Phase 7 reports” | `docs/phase7-gap-analysis.md:298-299` records 7E missing/partially implemented and 7F (`FileSentry`) missing; other 7C items are partial. Change to an accurate “7A–7C subset implemented; remaining Phase 7 items incomplete” statement. |
| `docs/known-limitations.md:132-133` | “Two writers on one evidence volume are unsafe and the second process fails to acquire the lock.” | Stage 17 observed a second pod start and write; locking is per-write `flock`, not a startup lock. `docs/deployment-kubernetes.md:218` already states the correct behavior. Fix the contradictory sentence. |
| `docs/reproducible-builds.md:65-68` | Two full release test builds produced identical `checksums.txt`, and every archive/binary/SBOM/manifest matched. | Stage 21 full builds with separate `GOMODCACHE` produced different SBOMs, checksums, and manifests. Remove or qualify the claim. |
| `docs/sbom-and-provenance.md:15` | “No timestamp and no serial number, so SBOMs are deterministic.” | Tool self-hashes under `metadata.tools[0].hashes` make SBOMs non-deterministic across caches. Correct the determinism claim and document the known limitation. |
| `docs/reproducible-builds.md:87` | Base image tags can move; digest pinning is “recommended but not enforced.” | `Dockerfile` lines 16-17 pin builder/runtime by multi-architecture index digest; `docs/ci-security.md` and Stage 17 also say digest-pinned. Remove stale text. |
| `docs/release-engineering.md:129` | Docker builder/runtime images “pinned by tag; release builds should add digests.” | Contradicted by digest-pinned `Dockerfile`. Correct the statement. |
| `docs/artifact-verification.md` | Describes strict mode as fail-closed on listed checks. | Does not disclose that non-strict mode accepts `dirty_tree: true` and incomplete checksum lists, and that strict attestation/cosign identity binding is incomplete. Fix verifier and align docs. |

### Documentation acceptance conclusion

**NOT ACCEPTABLE AS-IS for public release.** The core safety disclaimers are good and no independent-audit or complete-traffic-mediation claim was found. However, the specific stale claims above are public documentation errors and must be corrected before publication. `SECURITY.md` owner-action warning must stay until private reporting is enabled and verified.

## 11. Release blockers

All of the following must be closed or explicitly accepted by the project owner through a recorded decision before release:

1. **No clean, frozen, owner-approved source revision or tag.** Worktree is dirty (10 entries before this report); no tag exists; release artifacts would carry `dirty_tree: true` unless rebuilt from a clean commit.
2. **R-01 and R-02 owner acceptance is blank.** Decide accept-with-guardrails or block for architecture change. Keep the deployment conditions in the release notes and security docs.
3. **Full-artifact reproducibility fails.** Fix SBOM tool determinism or normalize/remove tool self-hash metadata; add a full-artifact reproducibility gate to CI/release; correct docs.
4. **No signatures, attestations, or strict verification pass.** Run the release workflow on an approved tag from GitHub-hosted runners; produce and verify cosign bundle, attestations, and strict verification. Fix verifier gaps first: reject `dirty_tree: true`, enforce checksum-list completeness, restrict identity to approved refs, and bind `gh attestation verify` to signer workflow and source digest; pin cosign version.
5. **Container/OCI release gate is unverified.** Build and strictly verify OCI archive, container SBOM, metadata, digest file, attestations, and signatures on the current approved revision; include container artifacts and verification in the release path. Do not treat Stage 17's old dirty-revision artifacts or CI smoke as release proof.
6. **Repository security controls are incomplete.** Enable and verify GitHub private vulnerability reporting; update `SECURITY.md`; protect `main` with required CI checks; protect `v*` tags with a ruleset; confirm `CODEOWNERS` enforcement; record the dependency automation decision.
7. **Windows and platform runtime gaps.** Complete T-14 on a native Windows runner; resolve or explicitly scope the Job Object post-start race and unsupported graceful `os.Interrupt`; test privileged Linux `CLONE_NEWNET`; test macOS amd64 or keep it compile-only with clear release-note limits.
8. **Dependency advisory disposition.** Upgrade `gobwas/ws` to `>=v1.6.0` and rerun tests/race/govulncheck/SBOM, or record a reviewed risk acceptance for `GO-2026-7150`.
9. **Documentation corrections.** Fix the seven documentation defects in section 10 before publishing README/release notes.
10. **Evidence fidelity fix.** Prevent remote `fail_closed` delivery failures from leaving an ALLOW/allowed local receipt for an operation that was actually blocked; record the correct final outcome.
11. **Release execution plan alignment.** Replace `--generate-notes` draft notes with approved limitation language; add container artifacts to the draft release or explicitly exclude them; run Gitleaks/security-assurance on the exact release tag or document the required tag rules.

## 12. Part F — Final recommendation

# **NOT READY**

Do **not** publish Watchman's first public release in the current state.

**Why not READY:** the security architecture has real default bypass boundaries (R-01 and R-02) without owner acceptance; the source tree is dirty and unfrozen; full release-artifact reproducibility fails; no signed or attested artifact exists; strict verification fails; the release workflow and container/OCI release path have never run; Windows and key platform paths are unverified; repository vulnerability reporting and branch/tag protections are not enabled; and public docs contain stale claims.

**Why not READY WITH DOCUMENTED LIMITATIONS:** the limitations are documented for many areas, but this is not only a scope caveat. Required release controls are absent or failing: clean revision, owner risk acceptance, reproducible full artifact set, artifact signatures/attestations, strict verification, release-workflow execution, and repository security settings. Documenting these gaps does not satisfy the public release gate.

**Path to reconsideration:** close or formally accept every item in section 11, rebuild from a clean approved revision and tag, run the GitHub release workflow, pass strict verification with identity and signer binding, verify the container/OCI artifacts, fix the public documentation, and record owner approval. Until then, keep the release blocked.

No publication or release action was taken. The project owner retains final release authorization.
