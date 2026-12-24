# Phase 15 — Comprehensive Engineering Baseline Audit

- **Date:** 2026-12-24
- **Repository:** `github.com/Sourojitbanerjee/WatchmanAI`
- **Branch and revision:** `main` at `3dd9de734921f71120737e29e960dd2c3a2884ca`; `origin/main` is at the same commit.
- **Scope:** Go backend, security architecture, MCP and agent network boundaries, evidence and verification, Docker and Kubernetes, CI/CD, cross-platform compatibility, testing and reliability, repository hygiene, and release engineering.
- **Out of scope:** Website, frontend, React application, UI, landing page, and visual design. Those files were not built, changed, or reviewed for design. They are reported only where they affect repository hygiene and the clean-tree release gate.
- **Audit type:** Read-only source and configuration audit, plus local verification commands. No production source code was modified. No tag, commit, push, release, container image, or public announcement was created.
- **Overall result:** **NOT RELEASE READY.** The backend has substantial verified controls, but release approval, runtime validation, dependency remediation, release workflow hardening, and clean-tree freeze remain incomplete.

## 1. Executive Assessment

Watchman is a substantial Go security boundary with strong local evidence: 64 Go packages compile; 179 test files exist; 32 fuzz targets match the Makefile, CI smoke workflow, and scheduled workflow; unit, integration, race, static, reproducibility, and local CLI checks pass. The Phase 9.2 and Phase 9.3 security fixes are present in source and covered by regression tests. The MCP listener hardening, fail-closed evidence default, and enabled MCP input/tool scanning defaults are implemented, not just documented.

The project is not ready for a public release or production deployment claim:

1. **No source revision is approved or frozen.** The backend and docs are committed at `3dd9de7`, but the working tree is dirty: 41 pre-existing entries, all under `website/` (30 modified, 11 untracked), plus this new untracked audit report. `scripts/release-build.sh` rejects the tree as dirty. No tag exists, and the Phase 10 snapshot commit is absent.
2. **The two High architectural risks remain open.** R-01 (direct sockets from child processes and unproxied applications) and R-02 (opaque HTTPS CONNECT without TLS interception) are confirmed in source. The Phase 9.4 owner decision block is blank.
3. **The release authenticity path is unexecuted.** No release tag, checksum bundle, SBOM set, or provenance attestation exists. `cosign`, `gh`, and a Docker daemon are unavailable here. The hosted release workflow has not been run or independently verified.
4. **Container and Kubernetes runtime behavior is unverified.** Static configuration checks pass, but no image was built, no container smoke test ran, no Compose stack ran, and no cluster, CNI, NetworkPolicy, storage, permission, or probe test ran.
5. **A direct dependency has a known module-level vulnerability.** `govulncheck v1.9.0` reports `GO-2026-7150` in `github.com/gobwas/ws@v1.5.0`, fixed in `v1.6.0`. The current code does not call the vulnerable symbols, but the dependency should be upgraded before release.
6. **The private vulnerability reporting channel is unconfirmed.** `SECURITY.md` still records the owner action to enable GitHub private vulnerability reporting. `gh` is absent, so repository settings, branch protection, and tag rulesets cannot be verified.
7. **Documentation has correctness and scope gaps.** The README marks Phase 7 as “Implemented” even though multiple Phase 7 stages are missing. Previous launch documents are stale about Git state, and `docs/release-engineering.md` describes a tag-only signing identity while `scripts/verify-release.sh` accepts `refs/heads` as well as `refs/tags`.
8. **Several security and reliability test gaps remain.** T-06, T-08, T-09, T-13, and T-14 remain open. CI runs tests only on Linux; Windows, macOS amd64, Linux arm64, and `js/wasm` have compile coverage only.

### Verified local command results

These are local results from this audit. They do not replace hosted CI, runtime deployment tests, or independent review.

| Check | Result |
|---|---|
| `go mod verify` | Exit 0. |
| `make tidy-check` | Exit 0. |
| `make fmt-check` | Exit 0. |
| `make vet` | Exit 0. |
| `make source-header-check` | Exit 0. |
| `make check-toolchain` | Exit 0. |
| `make check-deploy` | Exit 0 (static Dockerfile/Compose/Kubernetes checks and runtime config validation). |
| `make check-drift` | Exit 0. |
| `go test -count=1 ./...` | Exit 0. One package (`internal/cli/telemetry`) has no test files. |
| `go test -race -count=1 ./...` | Exit 0. |
| `make verify-repro` | Exit 0. All five targets produced identical hashes in two isolated builds. |
| `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -show verbose ./...` | Exit 0. 0 reachable vulnerabilities; 1 module-level vulnerability not called: `GO-2026-7150`. |
| Local CLI smoke | Source-built binary ran `version`, `presets`, generated a balanced config, `check` passed, and `test` reported 12/12. |
| `docker compose config -q` | Exit 0 (static validation only). |
| `kubectl kustomize deploy/kubernetes` | Exit 0; 368 rendered lines. |
| Workflow YAML parse | All four workflow files parse as YAML. |
| Release script syntax | All nine scripts pass `bash -n`. |
| Local Markdown link check | 83 Markdown files, 236 local links, 0 broken paths or anchors (excluding `website/`). |
| `VERSION=0.1.0 ... scripts/release-build.sh` on current tree | Exit 1: working tree is dirty. |
| `docker info` | Exit 1: Docker daemon unavailable. |
| Local release artifacts and tags | No `watchman`, `dist/`, `build/`, coverage files, or tags exist. |
| GitHub-hosted workflows | Not executed or verified with `gh`; `gh` is not installed. |

Reproducibility hashes from `make verify-repro`:

- `darwin/arm64`: `8d06f13e8097a0ba47d68fba2339a0bd108be998847af663a6909e053ea57913`
- `darwin/amd64`: `21420efddb0335279115ec47727292737c4b0395775ecfc5077360181e698022`
- `linux/amd64`: `9f680eeb6254bdbd08e387d8a602293b7c57705bbbba1589206b8c8a624205b1`
- `linux/arm64`: `b38566919a5d3d0c349e21c5535dcedc54bd0cfd614712b3f97b91f93dbf349b`
- `windows/amd64`: `4c3a98d0651283fe6b4d61859e142d86576064b75b0bae9e66d28101c3ca60e3`

## 2. Verified Completed Capabilities

| Capability | Source and test evidence | Audit conclusion |
|---|---|---|
| Strict configuration and immutable safety floor | `internal/config` strict YAML and canonical policy code; `internal/scanner/prompt_response.go`; `TestPhase93ResponseExemptDomainDoesNotBypassCorePromptInjection`; `TestPhase93SSRFFloorAndAlternateMetadataEncodings`; all tests and race tests pass. | Verified in source and tests. Exempt domains and suppressions do not bypass immutable core prompt-injection rules. |
| MCP HTTP listener hardening | `internal/mcp/proxy_http.go`: `hostAllowed`, origin validation, `constantTimeTokenEqual`, bearer-token check; `internal/cli/runtime/mcp.go`: `validateMCPListenerExposure` requires a token file for non-loopback binds; `internal/mcp/phase9_2_remediation_test.go` passes. | Verified in source and tests. Loopback listeners without a token still accept local processes, as documented. |
| Secure defaults for evidence and MCP scanning | `internal/config/defaults.go`: `TLSInterception.Enabled` false, `Evidence.FailPolicy` `fail_closed`, `MCPInputScanning.Enabled` true, `MCPToolScanning.Enabled` true; `internal/config/load.go` preserves explicit YAML `false`; Phase 9.2 tests pass. | Verified in source and tests. |
| Evidence and receipt integrity | `internal/receipt`, `internal/flightrecorder`, `internal/evidence`, remote delivery and verification packages; extensive tests, fuzz targets, and integration tests pass. | Verified at local unit/integration level. Independent cryptographic review is still absent. |
| HTTP forward-proxy SSE rolling inspection | `internal/httpstream/sse.go`, `internal/proxy/sse_stream.go`; bounded event, total, event-count, idle, and window limits; tests pass. `/fetch` still buffers and is bounded by response limits. | Verified in source and tests. Cross-event detection is limited by `window_bytes`; already forwarded events cannot be retracted. |
| MCP schema, baseline, and taint capabilities | `internal/mcp/tools/tools.go` checks external `$ref`/`$schema`, sensitive properties, malformed/oversized schemas, and persistence; `internal/mcp/chains/chains.go` implements bounded salted taint tracking; `watchman mcp baseline status|approve` exists in `internal/cli/runtime/mcp.go`; tests pass. | Verified basic implementation. This is not cryptographic server identity and does not implement every Phase 7C policy item. |
| Content entropy and cryptocurrency address detection | `internal/scanner/content_entropy.go` is wired into `internal/proxy/pipeline.go` and `internal/mcp/inspect.go`; validators in `internal/scanner/address_validators.go` and patterns in `internal/config/dlp_patterns.go`; Phase 7A tests pass. | Implemented and tested. Address-substitution policy and allowlisting are not implemented. |
| 32 fuzz targets and consistency | Actual `func Fuzz...` count is 32; the Makefile list, CI fuzz-smoke list, and scheduled workflow list all contain the same 32 package/target pairs. | Verified configuration consistency. This audit did not run `make fuzz-smoke` or the nightly fuzz durations. |
| Five-platform reproducible binary builds | `scripts/check-reproducibility.sh` and `make verify-repro` passed for all five targets with identical hashes. | Verified locally. Hosted CI and release artifacts were not produced. |
| Integration workflow suite | `internal/integration/phase11_2_e2e_test.go` has eight named `TestPhase112...` tests; the package passes, and the full race suite passes. The tests use real Watchman components and loopback `httptest` fixtures. | Verified at the tested local boundary. It is not a live agent, live container, or live cluster test. |
| Local CLI and configuration usability | Built binary runs `version`, `presets`, generates `balanced`, `check` returns OK, and `test` reports 12/12. | Verified locally as source build. `go build` without linker flags does not populate release metadata; see documentation findings. |
| Container and Kubernetes static security posture | `Dockerfile` uses non-root UID `65532:65532`, static build, healthcheck; `compose.yaml` sets read-only root, capability drop, no-new-privileges, loopback ports; Kubernetes manifests set non-root, read-only root, seccomp `RuntimeDefault`, `replicas: 1`, `Recreate`, ClusterIP, NetworkPolicy, and no service-account token. `check-deploy`, `docker compose config`, and Kustomize pass. | Verified statically. Runtime and image supply-chain checks are incomplete. |
| CI and release workflow structure | Four workflows exist; third-party actions are pinned to full commit SHAs; CI has validate, test, fuzz-smoke, cross-build, deployment, security, and container jobs; release has source, build, container, and manual draft-release jobs; release uses tag/commit validation and least-privilege permissions. | Structure reviewed. Hosted execution and several release gates are unverified; see gaps below. |
| Documentation and local links | 83 project Markdown files and 236 local links checked with 0 broken links/anchors. | Current links are valid. Claims and historical status fields need reconciliation. |

## 3. Outstanding Engineering Work

### Verified security and release findings

1. **R-01 — Direct child and unproxied network bypass is real.** `internal/mcp/proxy_stdio.go` starts MCP stdio children through `process.Start`; `internal/process/supervisor_linux.go` applies process groups, parent-death signal, and `prlimit64`, but no Linux network namespace, Landlock, or seccomp confinement. `internal/process/supervisor_darwin.go` builds a Seatbelt profile with `(allow default)`; it denies reads only for `.ssh`, `.aws`, `.gnupg`, and `.kube`, and does not deny outbound network access. Children can open sockets directly and bypass SSRF, DLP, prompt, policy, and approval controls. `watchman exec` and MCP children are supervised, but supervision is not network mediation.
2. **R-02 — Opaque CONNECT is real.** `internal/config/defaults.go` sets `TLSInterception.Enabled` false. `internal/proxy/forward.go` scans destination, port, and optional SNI, then dials and relays bytes bidirectionally when interception is disabled. Inner encrypted payloads are not inspected. The TLS interception path exists and has a unit test, but no real CA deployment was tested.
3. **Both High risks lack owner acceptance.** `docs/security/phase-9.4-security-closure.md` has an unchecked owner decision and blank guardrails fields. This audit does not accept the risks on the owner's behalf.
4. **Release candidate does not exist.** No tag exists; `docs/release-candidate-report.md` describes a temporary snapshot commit `2a39a53...` that is absent from repository Git objects. `docs/launch-readiness-audit.md` still says **NOT READY**. No owner approval for R-01/R-02 or any of the eight launch approval items is recorded.
5. **Current dependency vulnerability.** `github.com/gobwas/ws v1.5.0` is a direct dependency. `govulncheck v1.9.0` reports `GO-2026-7150` (“Unbounded decompression memory amplification in github.com/gobwas/ws/wsflate”), fixed in `v1.6.0`. It is not reachable through current code paths (0 affected symbols, 0 affected packages), but the module should be upgraded and rescanned before a release.
6. **Release identity and verification mismatch.** `docs/release-engineering.md` states the expected identity is `...release.yml@refs/tags/<tag>`. `scripts/verify-release.sh` accepts `@refs/(tags|heads)/.*`. The release workflow also supports `workflow_dispatch`; a manual run on `main` can produce a keyless identity for `refs/heads/main` while building an input tag. `verify-release.sh` does not reject a manifest with `dirty_tree: true`, and when `--commit` is omitted it does not require a full 40-character commit in the manifest or SBOM properties.
7. **Container release path is incomplete.** `.github/workflows/release.yml` container job builds an OCI archive, SBOM, metadata, digests, attestation, and signature, but has no post-signing verification or container smoke step. The `draft-release` job downloads only `release-bundle` (binary artifacts), so container files are not attached to the draft release. Base images (`golang:1.26.12-bookworm`, `gcr.io/distroless/static-debian12:nonroot`) and the Kubernetes init container (`busybox:1.38.0`) are tag-pinned, not digest-pinned. Kubernetes deployment image `watchman:0.0.0-dev` is a placeholder.
8. **Release draft notes are not the approved notes.** `draft-release` uses `gh release create ... --generate-notes`. The prepared release notes and known-limitations language in `docs/public-launch-materials.md` and `docs/first-release-execution-plan.md` are not supplied to the draft release.
9. **Deployment templates contain placeholder remote sink and image values.** `deploy/kubernetes/configmap.yaml` enables remote evidence with `https://evidence.example.invalid/...` and a placeholder token file; `secret.example.yaml` contains placeholder values. This is understandable for a template, but applying the manifests without editing them creates a failing remote sink and, under `best_effort`, possible record drops. Kubernetes NetworkPolicy egress is IPv4-only and allows TCP 443 only; operators must adapt it for HTTP, other ports, IPv6, or FQDN policy.
10. **Missing security features remain.** `FileSentry` exists only as configuration schema and validation (`internal/config/schema.go`, `load.go`, `validate.go`); no runtime package, watcher, git-hook protection, or CLI command exists. Linux Landlock/seccomp/user-network namespaces and hardened macOS Seatbelt network/credential restrictions are missing. MCP server trust (binary digest/URL identity), dedicated resource URI policy, and other Phase 7C items are absent. Integration discovery/wrapping, audit packets, decoupled/WASM verifier, cross-language vectors, transparency anchoring, `doctor`, SARIF reports, observability assets, and the full gauntlet are also absent. These are not all required for a binary-only release, but must be implemented or explicitly scoped out.
11. **MCP upstream private-address policy remains Low residual risk L-06.** `internal/mcp/transport/httpclient.go` sets `AddressPolicy{AllowPrivate: true}` for the default safe MCP dialer; metadata, link-local, multicast, unspecified, and zone destinations remain blocked. `docs/security/phase-9.2-remediation.md` records L-06, but `docs/known-limitations.md` does not contain a clear L-06 entry. Decide whether private MCP upstreams are intended and document the residual risk.
12. **Test gaps remain.** No test or implementation evidence was found for T-06 (concurrent hot reload under in-flight MCP requests), T-08 (kill switch/containment during active SSE/WebSocket/MCP streams), T-09 (real filesystem symlink-swap races), T-13 (per-transport MCP private/metadata SSRF tests), or T-14 (Windows-specific process/file permission tests). The project’s own security review records these as partial gaps.
13. **Disclosure and repository controls are unverified.** `SECURITY.md` explicitly says the repository page did not show a working private reporting button and requires the project owner to enable private vulnerability reporting. `gh` is not installed; remote settings, branch protection, required checks, tag rulesets, and repository security settings were not checked. No dependency bot configuration is present.
14. **Hosted CI, static tools, and release signing are unexecuted in this environment.** `staticcheck`, `gitleaks`, `syft`, `cosign`, `gh`, `cyclonedx-gomod`, `actionlint`, and `kubeconform` binaries are missing. Docker daemon is unavailable (`docker info` exit 1). No live cluster, remote evidence receiver, TLS interception deployment, or Windows/macOS/Linux arm64 runtime was tested. Workflow YAML parses and shell syntax passes, but action SHA pins and hosted execution were not independently checked.
15. **Build-context and workspace hygiene problems.** `.dockerignore` excludes `.freebuff` but not `website/`, `.cloud-attachments/`, `website/node_modules/`, `website/dist/`, or `website/tsconfig.*.tsbuildinfo`. Local `COPY . .` therefore includes 182 MB of website files and local attachment files in the builder stage. `scripts/check-reproducibility.sh` copies nearly the whole working tree into temporary build trees (excluding only `.git`, `.freebuff`, `dist`, `build`, and `*.log`), so local runs copy website dependencies and local artifacts too. Neither issue affects the final binary when the tree is clean, but both weaken build-context hygiene and reproducibility checks.

### Completed work incorrectly marked incomplete

- **`docs/phase7-gap-analysis.md` is historical and stale for Phase 7A–7C.** It is based on commit `4133088`. Current source implements:
  - content entropy in `internal/scanner/content_entropy.go`, wired into HTTP request scanning and MCP inspection;
  - Bitcoin Bech32/Base58Check, Ethereum EIP-55, and Solana validators/detection;
  - rolling SSE inspection and bounded HTTP forward-proxy SSE streaming in `internal/httpstream/sse.go` and `internal/proxy/sse_stream.go`;
  - MCP schema checks, persistent tool baselines, and explicit `watchman mcp baseline status|approve`;
  - salted taint/chain tracking in `internal/mcp/chains/chains.go`.
  The same document is still correct that address substitution/allowlisting, many Phase 7C policy items, stages 7D–7I, and three security-critical gaps (host containment, FileSentry, and full integration ecosystem) are not implemented.
- **The old “14 fuzz targets” / “58 packages” counts are stale.** Current tree has 32 fuzz targets and 64 Go packages. The launch audit and production readiness records are historical and should be read with their dates.
- **Core Phase 9–14 work is now committed.** The earlier audit/plan statements that the whole working tree is dirty at `f5469ea` are stale. Current HEAD is `3dd9de7`, includes commit `52e6d54` (docs, governance, workflows, and supporting changes), and only `website/*` is dirty. Release hygiene is still blocked because the tree is not clean and no release revision is approved.
- **RB-03 documentation fix is present.** `docs/artifact-verification.md` now tells users to download all release assets, explains the single-platform checksum workaround, and accurately describes `verify-release.sh` as requiring the full set. The historical candidate report’s generic “blocked by RB-01 through RB-07” sentence should not be read as saying RB-03 is still unfixed.
- **MCP listener, fail-closed defaults, and core prompt-injection floor are implemented and tested**, not merely planned; see the source and regression tests listed in section 2.

### Incomplete work incorrectly represented as complete

- **README Phase 7 status overclaims.** `README.md` says “Phase 7 | Extended security capabilities and hardening | Implemented; see Phase 7 reports.” The current source and `docs/phase7-gap-analysis.md`/`docs/phase7-roadmap.md` show that major stages 7D, 7E, 7F, 7G, 7H, and 7I remain unimplemented, and parts of 7C remain partial. The README should distinguish “implemented 7A–7C subset” from the full roadmap.
- **README Phase 4 “runtime isolation” is broader than enforced behavior.** Process supervision exists, but Linux Landlock/seccomp/user-network namespaces are not applied, and macOS Seatbelt does not restrict network egress. The known-limitations table is more accurate than the summary table.
- **`docs/release-engineering.md` describes a tag-only signing identity, while the verifier accepts branch identities.** This is a documentation and control mismatch, not a completed tag-only verification guarantee.

## 4. Security Risk Register

| Risk ID | Severity | Status | Finding and evidence | Required treatment |
|---|---|---|---|---|
| R-01 | **High** | Open; owner decision missing | Direct child or unproxied sockets bypass Watchman. Linux supervisor applies process groups and rlimits only; macOS Seatbelt uses `(allow default)` and does not deny network; Windows uses Job Objects without network isolation. MCP stdio launches through `process.Start`. | Owner accepts with enforceable network-isolation guardrails (network namespaces/container egress policy/firewall/NetworkPolicy), or release is blocked for OS-level isolation. Document verified deployment guardrails and test them on target platforms. |
| R-02 | **High** | Open; owner decision missing | CONNECT defaults to non-intercepting relay; only destination, port, and optional SNI are checked. Encrypted payloads receive no DLP/prompt inspection. TLS interception is optional and requires local CA trust. | Owner accepts with required TLS interception/terminating gateway for payload-inspecting deployments, or release is blocked for mandatory inspection. Document CA distribution and failure modes. |
| P15-R-03 | **Medium** | Open | `GO-2026-7150` in `github.com/gobwas/ws@v1.5.0` (unbounded decompression memory amplification in `wsflate`); fixed in `v1.6.0`. `govulncheck` reports no reachable vulnerable symbols, but this is a direct dependency and future use could become reachable. | Upgrade to a fixed release (at least `v1.6.0`), run `go mod tidy`, tests/race, and `govulncheck`; record the result. |
| P15-R-04 | **Medium** | Open | Release verification accepts `refs/heads` identities and does not reject `dirty_tree: true`; manual dispatch can sign from a branch ref. Container job lacks post-sign verification/smoke and `draft-release` omits container artifacts. | Restrict verifier identity to tag refs or explicitly approve branch use; enforce clean manifest and full commit; add container verification; align docs and workflow. |
| P15-R-05 | **High for deployment claims; Medium for binary-only release** | Open | No Docker image build/smoke, no multi-arch runtime test, no live Compose or Kubernetes cluster, CNI, NetworkPolicy, storage, permission, or probe validation. Base images and init image are tag-pinned; Kubernetes Watchman image is placeholder `watchman:0.0.0-dev`. | Build and smoke-test host and multi-arch image; run Compose/Kubernetes tests in a controlled environment; pin base and deployment images by digest; record evidence. |
| P15-R-06 | **High** | Open | Public vulnerability reporting is not confirmed enabled; `SECURITY.md` marks it as an owner action; `gh` unavailable; repository branch protection and tag rulesets unverified. | Enable and test private vulnerability reporting; configure and verify branch/tag protections; record confirmation in `SECURITY.md` and release record. |
| P15-R-07 | **Medium** | Open | Test gaps T-06, T-08, T-09, T-13, T-14; hosted CI not executed here; gitleaks/staticcheck/actionlint/kubeconform not run locally; platform runtime coverage is sparse. | Add missing regression tests, run all pinned tools and hosted CI, and add platform runtime jobs or explicitly narrow support claims. |
| P15-R-08 / L-06 | **Low** | Open / documentation gap | MCP upstream default dialer allows private addresses (`AddressPolicy{AllowPrivate: true}`); metadata/link-local/multicast/unspecified/zone destinations stay blocked. Only Phase 9.2 remediation table records L-06; known-limitations lacks a clear entry. | Decide intended MCP private-upstream policy; add explicit config or document accepted residual risk and detection/guardrail in `docs/known-limitations.md`. |
| P15-R-09 | **Medium** | Open | FileSentry runtime, Linux Landlock/seccomp/user-network namespaces, hardened macOS Seatbelt network/credential restrictions, MCP server identity/trust, and dedicated MCP resource policy are missing. | Implement or obtain owner approval to exclude from first release; update README and known limitations to match actual scope; add tests for any implemented control. |
| P15-R-10 | **Low** | Open | Build context includes website and local attachment artifacts because `.dockerignore` misses `website/`, `.cloud-attachments/`, and generated website files; reproducibility copy includes the same large tree. | Extend `.dockerignore` and reproducibility excludes; verify build context and clean checkout behavior. |
| P15-R-11 | **Medium (documented)** | Open residual risks | L-03 to L-15 remain documented: TLS CA trust, bounded streaming windows, optional binary WebSocket frames, pattern detection, remote evidence retention/availability, single evidence writer, Kubernetes CNI limits, platform differences, admin token trust, trusted DNS, and unexecuted deployment behavior. | Keep visible in release notes and deployment docs; obtain explicit owner acceptance for applicable residual risks before publication. |

## 5. Runtime Testing Gaps

| Area | What was checked | What is missing |
|---|---|---|
| Local Go runtime | Full unit tests, race tests, integration suite, CLI smoke on `darwin/arm64`, reproducibility builds for five targets. | No independent fuzz-smoke run in this audit; no full nightly fuzz duration; no external security review. |
| Container | `docker compose config -q`, static `check-deploy`, Dockerfile review. | Docker daemon unavailable (`docker info` exit 1); no `docker build`, image smoke, non-root/read-only runtime verification, container SBOM, OCI archive, multi-arch build, or digest verification. |
| Compose | Static configuration validation; loopback ports, read-only root, capability drop, user, healthcheck reviewed. | No live `docker compose up`, no volume ownership/lock test, no shutdown/SIGTERM runtime test. |
| Kubernetes | Kustomize rendered 368 lines; static security script and runtime config validation passed. | No cluster, kubeconform execution, CNI NetworkPolicy enforcement, DNS/FQDN egress, PVC/storage ownership, init container secret copy, probes, single-writer rollover, or pod restart test. |
| Release signing and provenance | Workflow configuration reviewed; local scripts parse; `verify-release.sh` fail-closed behavior documented. | No tag, no GitHub-hosted release run, no cosign/gh attestations, no checksum bundle, no strict verification against real artifacts. |
| Remote evidence/SIEM | Local unit/integration tests for remote queue and delivery paths. | No real remote receiver, object-lock/retention verification, TLS endpoint, SIEM/webhook endpoint, or failure-injection against a real service. |
| TLS interception | Unit test path exists. | No real local CA installation, client trust, passthrough-domain, certificate rotation, or production TLS endpoint test. |
| Platforms | `darwin/arm64` local tests and smoke; five-target cross-compilation and reproducibility. | No native Linux arm64, macOS amd64, Windows amd64, or `js/wasm` runtime test; no Windows process/ACL test; no Linux namespace/Landlock/seccomp runtime test; no macOS Seatbelt live bypass test. |
| Hosted CI | All four workflow YAML files parse; action pins are 40-character SHAs; 32 fuzz targets match. | No hosted workflow run, actionlint, kubeconform, gitleaks, staticcheck, or GitHub API verification; no evidence that pinned actions resolved or ran. |

## 6. CI/CD Gaps

Verified present:

- Four workflows: `ci.yml`, `fuzz-scheduled.yml`, `release.yml`, and `security-continuous.yml`.
- All third-party actions use full commit-SHA pins.
- CI runs formatting, tidy, headers, toolchain, vet, tests, race tests, reproducibility, staticcheck, actionlint, bounded fuzz smoke, five-target cross-build, static deployment checks, Compose/Kustomize/kubeconform/config validation, govulncheck, gitleaks, and a Linux container build/smoke job.
- Release workflow has read-only top-level permissions, separate source/build/container jobs, tag format and tag/commit checks, strict binary verification, and manual draft-release gating.

Gaps:

1. **Tag-only release identity is not enforced.** `verify-release.sh` accepts both `refs/tags` and `refs/heads`, while `release.yml` permits manual dispatch. A manual dispatch from the default branch can sign with a branch identity.
2. **Release verifier does not enforce all release invariants.** It accepts `dirty_tree: true` in a manifest and does not enforce a full source commit or dirty-tree check when `--commit` is omitted.
3. **Release source job does not run deployment or secret checks.** It runs Go checks, tests, race, staticcheck, govulncheck, and reproducibility, but not `check-deploy`, `check-drift`, gitleaks, or actionlint. CI covers some of these only on main/PRs, not necessarily for the exact tag run.
4. **Container release job lacks a verification gate.** It signs digests but does not run `cosign verify-blob` or attestation verification on its own outputs; it does not run a container smoke test; `draft-release` does not download or attach `container-bundle`.
5. **Draft release notes do not use the prepared notes.** `gh release create --generate-notes` can omit required limitations, guardrails, and approval details.
6. **Base and deployment images are not digest-pinned.** Dockerfile, release workflow, Compose, and Kubernetes manifests use tags or placeholders. Release builds should pass digest-pinned `GO_IMAGE` and `RUNTIME_IMAGE`; deployment manifests need an approved image reference.
7. **Hosted CI evidence is absent in this environment.** `gh` is not installed; no run IDs or logs were available. `gitleaks`, `actionlint`, `kubeconform`, and `staticcheck` are not installed locally. Workflow YAML parsing and `bash -n` are not equivalent to actionlint or hosted execution.
8. **CI runner tools are partly unpinned.** `kubectl kustomize` and `docker compose` rely on the Ubuntu runner's preinstalled versions; only Go, actionlint, kubeconform, and Go-based tools have explicit pins.
9. **Local reproducibility script copies excessive workspace content.** `scripts/check-reproducibility.sh` includes website dependencies and local artifacts in its temporary source copies because its exclude list is narrow.
10. **Static deployment script has shallow checks.** `scripts/check-deployment-security.sh` uses substring assertions, including a mistyped loopback regex (`255.0.0.1|127.0.0.1`), and does not check digest pinning or `.dockerignore` coverage of local workspace artifacts.

## 7. Cross-Platform Gaps

| Platform | Compile/CI | Runtime coverage | Gaps |
|---|---|---|---|
| macOS arm64 | Local build/tests and release build; CI cross-compile. | Local developer-host tests and smoke only. | No macOS CI runner; release binaries are not signed/notarized; Seatbelt is not a network sandbox; no hardened credential/network Seatbelt profile. |
| macOS amd64 | CI cross-compile and reproducibility build. | None. | No runtime test; Gatekeeper/notarization absent. |
| Linux amd64 | CI test, race, fuzz, container smoke jobs configured. | Container smoke configured in CI, not run here; local tests run on macOS, not native Linux. | No local hosted CI evidence; Docker daemon unavailable; no live Kubernetes/cluster test; no network-namespace/Landlock/seccomp runtime test. |
| Linux arm64 | CI cross-compile; multi-arch container build configured. | None. | No native runtime test; no container arm64 smoke; no kernel isolation test. |
| Windows amd64 | CI cross-compile; reproducibility build passes. | None. | No Windows runner; POSIX modes and `flock` are no-ops; Job Object process controls only; no ACL/process/file tests; no Authenticode/installer; release scripts require Unix shell. |
| `js/wasm` | CI compile on linux/amd64 job. | None. | Cannot spawn subprocesses; no runtime tests; not a release artifact. |

Additional cross-platform concerns:

- The test suite and CI `test` job run only on Ubuntu. Platform-specific source files exist for `supervisor_windows.go`, `supervisor_darwin.go`, `supervisor_linux.go`, `secperm_windows.go`, and `securefile/open_windows.go`, but there are no `_windows_test.go` or `_darwin_test.go` test files in the tree; platform behavior relies on build tags and host-local tests.
- `scripts/container-smoke.sh` uses `sudo` for cleanup/chown when not running as root; it is designed for a CI runner or root-capable host, not an arbitrary unprivileged local shell.
- Kubernetes NetworkPolicy is IPv4-only (IPv6 egress absent) and permits only TCP 443 upstream; this is documented but narrows deployment support.

## 8. Repository Hygiene Issues

### Verified Git and workspace state

- Branch `main`; HEAD and `origin/main` are both `3dd9de734921f71120737e29e960dd2c3a2884ca`.
- Git tag count: 0.
- Working tree before this report was added: 41 entries, all under `website/`:
  - 30 modified files (`website/index.html`, `website/public/favicon.svg`, `website/src/**`);
  - 11 untracked files (`website/src/components/**` and `website/src/data/**` additions).
- After this report was created, the working tree has those same 41 website entries plus this new untracked `docs/phase15-baseline-audit.md`; no production source or other project file changed.
- Non-website paths: clean relative to HEAD. This means the backend, docs, workflows, and deploy assets reviewed by this audit are committed at HEAD.
- Release artifacts: `watchman`, `dist/`, `build/`, `coverage.out`, and `coverage.html` are absent.
- Phase 10 snapshot `2a39a53...` is absent from the Git object database.
- `website/dist/` (864 KB), `website/node_modules/` (~181 MB), `website/tsconfig.app.tsbuildinfo`, and `website/tsconfig.node.tsbuildinfo` are present and ignored by `website/.gitignore`.
- `.cloud-attachments/.gitignore`, `.cloud-attachments/2944a393...png` (~44 KB), `.freebuff/.gitignore`, and `.freebuff/project-id` are present and ignored; they are local workspace/tool artifacts, not tracked project files.
- No website build should be run as part of Stage 15. Website disposition is an owner decision; the website changes must not be mixed into a backend release commit without review.

### Specific hygiene findings

1. **Release build is blocked by workspace dirtiness.** `VERSION=0.1.0 scripts/release-build.sh` exits 1 because `git status --porcelain` is non-empty. Before this report existed, the 41 entries were all under `website/`; this new untracked report also makes the tree dirty.
2. **`.dockerignore` omission.** It excludes `.freebuff`, but not `website/`, `.cloud-attachments/`, `website/node_modules/`, `website/dist/`, or `website/tsconfig.*.tsbuildinfo`. A local Docker build context includes these paths; CI's clean checkout includes tracked website source.
3. **`.gitignore` does not name `.cloud-attachments/` or `.freebuff/` at root**, though nested `.gitignore` files cause both to appear ignored. Confirm this is intentional for local tooling and keep them excluded from commits, archives, and Docker build contexts.
4. **Reproducibility script copies local workspace state.** `scripts/check-reproducibility.sh` excludes only `.git`, `.freebuff`, `dist`, `build`, and `*.log`; it copies website dependencies and `.cloud-attachments` into temporary source trees.
5. **Stale audit prose.** `docs/launch-readiness-audit.md` still says 43 dirty entries at `f5469ea`; `docs/first-release-execution-plan.md` says 46 entries at `f5469ea`; before this report, the working tree had 41 entries at `3dd9de7`, all under `website/`. `docs/security-review/README.md` still says the working tree contains uncommitted changes without distinguishing website-only dirtiness. `docs/installation.md` shows `go build -trimpath -o watchman ./cmd/watchman` and then “Observed output from a local build” with populated commit/date/Go version; raw `go build` here printed `build date: unknown`, `git commit: unknown`, and `go version: unknown` because metadata is injected by the Makefile/release linker flags. Clarify that the populated example comes from `make build` or a release build.
6. **No dependency update automation.** No Dependabot or equivalent configuration exists; the dependency vulnerability requires a manual upgrade task.
7. **No generated release artifacts are present.** This is good. Do not create `dist/`, `build/`, or release binaries during audit-only work.
8. **Historical reports need status labels.** `docs/phase7-gap-analysis.md`, `docs/production-readiness.md`, and `docs/release-candidate-report.md` contain old counts, old commits, and old blocker states. Keep them dated and reconcile current summaries rather than treating them as current status.

## 9. Prioritized Remediation Plan and Acceptance Criteria

Priority defines order, not approval to skip an earlier gate. P0 items block release; P1 items block a release claim or deployment scope; P2 items may be explicitly excluded from the first release by the owner, but the exclusion must be written down.

| Task ID | Priority | Task | Acceptance criteria |
|---|---|---|---|
| P15-01 | P0 | Obtain explicit owner decision for R-01/R-02, or implement the architectural mitigations; record release scope and deployment guardrails. | `docs/security/phase-9.4-security-closure.md` and the release record have a signed owner decision. If accepted, release notes, README, known limitations, and deployment guides list enforceable guardrails (network isolation, TLS interception/egress gateway). If rejected, no release proceeds until OS isolation and/or mandatory TLS inspection is implemented and verified. |
| P15-02 | P0 | Freeze the release baseline and resolve website-only dirtiness without unreviewed changes. | Owner decides whether website work is committed separately or set aside. At the approved commit, `git status --porcelain` is empty, `git rev-parse HEAD` is recorded, and `VERSION=0.1.0 DIST_DIR=<fresh> ./scripts/release-build.sh` no longer fails on tree dirtiness. Backend release paths contain no unreviewed website changes. |
| P15-03 | P0 | Upgrade `github.com/gobwas/ws` from `v1.5.0` to a fixed release (`>=v1.6.0`) and verify dependency/vulnerability status. | `go.mod`/`go.sum` updated; `go mod tidy` and `go mod verify` pass; `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -show verbose ./...` reports no reachable vulnerability and no unexplained module-level vulnerability; unit/race tests pass; dependency inventory/SBOM generation reflects the new module version. |
| P15-04 | P1 | Harden release verification and workflow. | `verify-release.sh` accepts only the approved signing identity (tag-only by default, or an explicitly documented alternative); it rejects `dirty_tree: true` and missing/non-40-hex commit evidence; build and container jobs verify their own signatures/attestations and container digests; container smoke is part of the release path if containers are in scope; `draft-release` uses the approved release notes and includes or explicitly excludes container artifacts. |
| P15-05 | P1 | Validate container, Compose, and Kubernetes runtime paths and pin images. | Docker daemon-enabled environment builds linux/amd64 and linux/arm64 images; `scripts/container-smoke.sh` passes for host smoke; OCI archive, container SBOM, metadata, digest file, attestation, and signature are generated and verified; Compose live smoke passes; Kubernetes cluster test passes NetworkPolicy, DNS, storage ownership, secret copy, probes, single-writer rollover, and SIGTERM checks; `GO_IMAGE`, `RUNTIME_IMAGE`, `busybox`, and deployment Watchman images are digest-pinned and `docker compose config -q`/Kustomize/kubeconform pass. |
| P15-06 | P1 | Confirm security disclosure and GitHub repository controls. | GitHub private vulnerability reporting is enabled and tested by the owner; `SECURITY.md` reflects the confirmed state; `main` branch protection/required checks and `v*` release tag ruleset are configured and verified; repository settings, advisories link, and any dependency automation decision are recorded. `gh` or equivalent evidence is attached. |
| P15-07 | P1 | Close test gaps and add platform runtime coverage. | Tests exist and pass for T-06, T-08, T-09, T-13, and T-14; full unit, race, fuzz-smoke, and integration runs pass; CI has runtime jobs for Windows, macOS, Linux arm64, or the owner explicitly narrows platform support claims in README/docs/release notes; `platform-support.md` matches actual evidence. |
| P15-08 | P1 | Decide and implement or exclude host containment and workspace integrity features (R-01 mitigation, Linux Landlock/seccomp/user-network namespaces, hardened macOS Seatbelt, FileSentry runtime/git-hook monitoring, `watchman integrity`/runtime wiring). | For every included control, code, tests, and live platform tests exist and pass (including direct-socket denial and credential-read denial). For every excluded control, README, known limitations, roadmap, and release notes say it is not implemented and not claimed. |
| P15-09 | P2 | Resolve MCP server trust/resource-policy and L-06 private-upstream decisions. | Either implement server identity/binary-digest pinning and resource URI policy with tests, or document the exact non-goals. Decide L-06; add an explicit `docs/known-limitations.md` entry and configuration guidance, or enforce a private-address policy with tests. |
| P15-10 | P2 | Reconcile remaining Phase 7D/7G/7H/7I gaps and release scope. | Owner decides whether integration discovery/wrapping, audit packets, standalone/WASM verifier, transparency anchoring, `doctor`, SARIF/reporting, Grafana/alerts, and full gauntlet are in v0.1.0. Implemented items have tests and validation; excluded items are labeled not implemented/out of scope in README, phase roadmap, and release notes. README no longer says all of Phase 7 is implemented without qualification. |
| P15-11 | P1 | Fix build-context and workspace hygiene. | `.dockerignore` excludes `website/`, `.cloud-attachments/`, `website/node_modules/`, `website/dist/`, `*.tsbuildinfo`, and other local-only artifacts; reproducibility copy excludes the same local/generated paths; a clean checkout build context contains only intended project inputs; `git status --porcelain` has no accidental artifacts; untracked/ignored workspace files are documented as local-only or removed by their owner. |
| P15-12 | P1 | Reconcile documentation with current state and add release installation guidance when authorized. | `launch-readiness-audit.md`, `first-release-execution-plan.md`, and security-review status notes reflect current commit/counts; installation docs distinguish raw `go build` from Makefile/release linker flags; release docs state the actual verifier identity policy; after assets exist, add verified download/checksum/SBOM/provenance/install instructions; link check passes with 0 broken links/anchors. |
| P15-13 | P1 | Run hosted CI and all pinned security/deployment tools in a controlled environment. | `actionlint` passes all workflows; kubeconform strict validation passes; `gitleaks` passes; `staticcheck` passes; `make fuzz-smoke` passes; all hosted workflows are executed and recorded; Docker/Compose/Kubernetes runtime evidence is attached; failures are fixed and re-run. |
| P15-14 | P0 | Execute the approved final release gate only after the above is accepted. | All eight owner approval items in `docs/first-release-execution-plan.md` are complete for the exact approved commit, version, notes, binaries/checksums, SBOM/provenance, GitHub release, container scope, and announcement. Tag is created only after approval; release workflow runs from the approved tag; strict verification passes; owner explicitly authorizes publication; post-publication checks verify release, artifacts, checksums, installation instructions, links, version, and URL. No publication occurs before authorization. |

## 10. Exact Verification Commands

Run from the repository root on a clean checkout, with Go `1.26.12` and the required tools installed. Commands marked “not available here” still form part of the acceptance gate.

### Go backend, security, and tests

```bash
go version
go mod verify
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -show verbose ./...

make tidy-check
make fmt-check
make vet
make source-header-check
make check-toolchain
make check-deploy
make check-drift

go test -count=1 ./...
go test -race -count=1 ./...
go test -count=1 ./internal/integration

make security-assurance
make verify-repro
make fuzz-smoke
```

`make fuzz-smoke` is the full 32-target, 10-second-per-target smoke run. It is not equivalent to the scheduled 180-second-per-target run.

### Static tools and workflow checks

```bash
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12

go run github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0 \
  -strict -summary -kubernetes-version 1.31.0 \
  /tmp/watchman-render.yaml
```

Run `gitleaks` in the repository (or use the pinned CI action) and record the result. It was not installed in this audit.

### CLI smoke on a temporary binary

```bash
tmp="$(mktemp -d)"
go build -trimpath -o "$tmp/watchman" ./cmd/watchman
"$tmp/watchman" version
"$tmp/watchman" presets
"$tmp/watchman" generate config --preset balanced -o "$tmp/watchman.yaml"
"$tmp/watchman" check --config "$tmp/watchman.yaml"
"$tmp/watchman" test --config "$tmp/watchman.yaml" --fail-on-gap
"$tmp/watchman" sandbox probe
rm -rf "$tmp"
```

Raw `go build` does not inject release metadata. Use `make build` or the release script when checking version/commit/build-date output.

### Deployment static checks

```bash
docker compose config -q
kubectl kustomize deploy/kubernetes >/tmp/watchman-render.yaml
wc -l /tmp/watchman-render.yaml
./scripts/check-deployment-security.sh
```

### Runtime checks that require a Docker host or cluster

```bash
docker info
docker build --build-arg VERSION=ci --build-arg GIT_COMMIT="$(git rev-parse HEAD)" -t watchman:ci .
./scripts/container-smoke.sh
# Compose: start with a reviewed config/secrets in an isolated test environment.
# Kubernetes: apply to a disposable cluster and test NetworkPolicy, DNS,
# storage ownership, secret copy, probes, single-writer behavior, and shutdown.
```

Do not treat `docker compose config -q`, Kustomize rendering, or `scripts/check-deployment-security.sh` as runtime proof.

### Release artifact and signature checks (after owner approval and tag only)

```bash
# Release build requires a clean working tree and a full commit.
git status --porcelain
VERSION=0.1.0 RELEASE_COMMIT="$(git rev-parse HEAD)" \
  DIST_DIR="$(mktemp -d)/dist" ./scripts/release-build.sh

# On the published/downloaded bundle with cosign and gh installed:
./scripts/verify-release.sh \
  --dir ./dist \
  --version 0.1.0 \
  --repo Sourojitbanerjee/WatchmanAI \
  --commit <full-approved-commit> \
  --strict
```

Do not set `ALLOW_DIRTY=1` for a real release. Do not create or push a tag before owner approval.

### Repository and documentation checks

```bash
git status --porcelain
git tag
git rev-parse HEAD
git rev-parse origin/main
git diff --check
```

Documentation link check from this audit: 83 project Markdown files, 236 local links, 0 broken paths or anchors, excluding `website/`. Re-run an equivalent checker after any documentation edit and require 0 broken links/anchors.

## 11. Stage 16 Onward Task List

Implement these in order, with the acceptance criteria in section 9. Do not begin a task marked P0 without an explicit owner decision where required.

1. **P15-01 — Owner decision on R-01/R-02 and release scope.** Record acceptance with deployable guardrails or block release for architectural work.
2. **P15-02 — Clean baseline and website disposition.** Freeze a clean, reviewed commit; resolve the 41 dirty website entries outside the backend release path.
3. **P15-03 — Dependency remediation.** Upgrade `github.com/gobwas/ws` to a fixed release and clear `GO-2026-7150` under `govulncheck`.
4. **P15-04 — Release workflow hardening.** Enforce tag-only identity or explicit branch policy, enforce `dirty_tree: false`, verify container artifacts, attach or exclude container bundles deliberately, and use approved release notes.
5. **P15-05 — Container, Compose, and Kubernetes runtime validation.** Build and smoke-test images, verify container SBOM/metadata/digests/attestations, test a live cluster path, and pin base/deployment images by digest.
6. **P15-06 — Disclosure and repository governance.** Enable and verify GitHub private vulnerability reporting, branch protection, required checks, tag rulesets, and dependency automation decisions.
7. **P15-07 — Test and platform coverage.** Close T-06, T-08, T-09, T-13, and T-14; add native Windows/macOS/Linux arm64 runtime jobs or narrow support claims.
8. **P15-08 — Host containment and FileSentry.** Implement Linux Landlock/seccomp/user-network isolation, hardened macOS Seatbelt network/credential rules, and runtime FileSentry/git-hook protection, or explicitly exclude and document them.
9. **P15-09 — MCP trust, resource policy, and L-06.** Implement or document server identity/binary pinning, resource URI policy, and the private MCP upstream decision.
10. **P15-10 — Remaining Phase 7 feature scope.** Implement or explicitly descope integration tooling, audit packets/standalone/WASM verifier/transparency anchors, `doctor`, SARIF/reporting, observability assets, and the full adversarial gauntlet; correct the README Phase 7 status.
11. **P15-11 — Build context and workspace hygiene.** Extend `.dockerignore` and reproducibility excludes; remove or isolate local attachments, website build outputs, and generated metadata from build inputs.
12. **P15-12 — Documentation reconciliation and release installation guidance.** Update stale commit/count/status statements, fix raw-build metadata wording, align verifier-identity documentation, and add verified release-download/install instructions after assets exist.
13. **P15-13 — Hosted CI and tool verification.** Run actionlint, kubeconform, gitleaks, staticcheck, fuzz smoke, Docker/Compose/Kubernetes checks, and all hosted workflows; record results and fix failures.
14. **P15-14 — Final owner-approved release execution.** Complete all eight approval fields for the exact approved revision; create the tag only after approval; build, verify, and publish only authorized actions; independently verify release artifacts, checksums, installation instructions, links, version, and release URL; report any failure and record the result.

**Audit stop point:** This report records the verified baseline only. It does not approve a release, accept R-01/R-02, change security policy, create a tag, push a commit, or publish any artifact.
