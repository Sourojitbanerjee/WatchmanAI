# Phase 10.4 — Release Candidate Validation Report

- Date: 2026-12-21
- Candidate version: `0.0.0-rc.1`
- Candidate source snapshot: `2a39a53d95bb391a6639f98403b527a4fb454033` (local snapshot commit, not a repository commit or tag)
- Candidate artifact directory: `dist` directory inside a temporary snapshot
- Decision: **Not ready for release.** The local macOS arm64 binary candidate passes its build, integrity, SBOM, CLI, configuration, and security smoke checks, but release blockers remain.
- Actions not taken: no Git tag created, no artifact published, no GitHub release created.

## 1. Candidate construction and environment

The repository working tree has 37 modified or untracked files from earlier Phase 9 and Phase 10 work. A clean `release-build.sh` run in the repository was correctly rejected with exit code 1.

To validate the current source without changing repository Git history, a clean temporary source tree was copied from all non-ignored working-tree files (486 files), initialized as a local Git repository, and committed locally. This snapshot was used for the clean build. It is not an upstream commit and does not replace the requirement for a reviewed commit in the real repository.

The clean build was run with `VERSION=0.0.0-rc.1` and produced all five supported targets. The release manifest records `"dirty_tree": false`, commit `2a39a53d95bb391a6639f98403b527a4fb454033`, build date `2026-12-21T08:43:54Z`, and Go toolchain `go1.26.12`.

Environment:

- Host: macOS arm64
- Go toolchain: `go1.26.12` via the pinned toolchain
- Docker CLI present, Docker daemon unavailable (`docker info` exit 1)
- `cosign`, `gh`, and `syft` not installed; `cyclonedx-gomod` was installed by the release script through Go
- `kubectl` and `docker compose` available

## 2. Validation results

| Area | Result | Evidence |
|---|---|---|
| Clean build | Pass for clean snapshot; repository itself blocked | Snapshot `release-build.sh` exit 0 with `dirty_tree: false`; repo build rejected dirty tree with exit 1. |
| Version information | Pass | Extracted macOS arm64 binary printed version `0.0.0-rc.1`, build date `2026-12-21T08:43:54Z`, commit `2a39a53d95bb391a6639f98403b527a4fb454033`, Go `go1.26.12`. Matches build-info and manifest. |
| Cross-platform artifacts | Build and format pass; runtime only host target | Five archives contain `LICENSE`, `NOTICE`, and executable `watchman` (`watchman.exe` on Windows) with mode `0755`. Formats: Mach-O arm64/x86_64, static ELF x86-64/aarch64, PE32+ Windows x86-64. Only macOS arm64 was executed. |
| Checksums | Pass for complete release directory; fail for partial download | Full RC directory `shasum -a 256 -c` exit 0; tampered archive caused checksum and manifest failure, exit 1. Single-platform download failed because other platform files are listed in checksums. |
| SBOM | Structure pass | Five CycloneDX 1.6 JSON files, 7 components each on Unix targets and 8 on Windows, correct version and source revision, license evidence present. `verify-release.sh` structural validation passed. |
| Build provenance | Configured; not validated locally | Release workflow contains GitHub attestations and cosign signing steps. Local RC has no checksum bundle or GitHub attestation. `verify-release.sh --strict` failed closed: `cosign` and `gh` missing. |
| CLI functionality | Pass | `presets`, `generate config`, `check` (text and JSON), `test`, `scan`, `explain`, `signing`, `evidence`, and runtime startup tested using extracted macOS arm64 binary. |
| Configuration loading | Pass | Generated balanced config validated; missing config exit 2; malformed YAML exit 2; group/world-writable config (mode 0666) rejected exit 2. |
| Security-related commands | Pass for tested cases | `watchman test` passed 12/12 attack/benign vectors. `scan` detected U+202E and exited 1. `explain --text` blocked prompt injection and exited 3. `signing keygen/sign/verify` passed. Signed `evidence record/verify` returned `VALID` and authenticated signature. |
| Runtime proxy startup | Pass smoke | `watchman run --listen 127.0.0.1:18888 --forward --ws` started and printed listening message; process stayed alive until stopped by test. |
| Docker image build | **Blocked** | `docker build -t watchman:0.0.0-rc.1 .` failed because the Docker daemon was unavailable (the local Docker socket did not exist). No image, container SBOM, or container metadata was produced. |
| Deployment manifests | Static pass; runtime and release image blocked | `make check-deploy` exit 0; `kubectl kustomize deploy/kubernetes` exit 0 (368 rendered lines); `docker compose config` exit 0. Manifests use placeholder `watchman:0.0.0-dev`, `watchman:local`, and tag-pinned `busybox:1.38.0`; no live cluster or Compose runtime test. |
| Existing test suites | Pass | `go test -count=1 ./...` exit 0; `go test -race -count=1 ./...` exit 0; `make vet fmt-check source-header-check check-toolchain check-deploy check-drift` exit 0; `make verify-repro` exit 0 for all five targets. |
| Installation and verification instructions | **Partial failure** | Full asset download can be verified and installed locally. Documented single-platform download flow fails checksum verification on macOS and fails `verify-release.sh`; README lacks a binary release installation section. Details below. |

### New-user workflow check

Tested as a new user using local artifacts only:

1. Full artifact set copied to a download directory: `shasum -a 256 -c watchman_0.0.0-rc.1_checksums.txt` passed, and `verify-release.sh` non-strict passed.
2. Platform-only download matching `docs/artifact-verification.md` (macOS arm64 archive, SBOM, checksums, build-info, dependencies, manifest):
   - `shasum -a 256 -c` failed with exit 1 because checksums also list the other four platforms' archives and SBOMs.
   - `verify-release.sh` failed with exit 1 because it requires all five platform archives and SBOMs.
3. Archive extracted; binary executed `version` and `presets`; `generate config --preset balanced` worked; `check`, `test`, `scan`, `signing`, `evidence`, and short `run` startup succeeded.
4. Strict verification failed closed because local RC has no checksum signature bundle and `cosign`/`gh` are absent.

## 3. Release blockers

Classification key:

- **Blocker** — must be resolved or explicitly scoped out by the project owner before any public release.
- **Conditional blocker** — blocks a specific release claim or deployment mode, but a narrower release can proceed if the claim is removed and documented.

| ID | Blocker | Classification | Required action |
|---|---|---|---|
| RB-01 | Main repository working tree is dirty and uncommitted. The clean candidate uses an ephemeral local snapshot commit, not a reviewed repository commit. | **Blocker** | Review and commit all Phase 9/10 changes in the main repository; rebuild from that commit with a clean tree. |
| RB-02 | Phase 9.4 High architectural risks R-01 (direct subprocess/unproxied network bypass) and R-02 (opaque HTTPS without TLS interception) have no recorded project-owner acceptance. | **Blocker** | Record explicit owner acceptance with deployment guardrails, or block release for architectural change. |
| RB-03 | Verification instructions fail for the documented single-platform download on macOS. `shasum` has no ignore-missing option, and `verify-release.sh` requires all five platform artifacts, SBOMs, and manifest entries. | **Blocker** | Tell users to download all release assets, or add a single-platform checksum/verification mode. Fix the duplicate stale sentence in `docs/artifact-verification.md` about non-strict checks. |
| RB-04 | Docker image was not built or runtime-tested because the Docker daemon is unavailable. No container image, container SBOM, container metadata, or container digest exists for this candidate. Dockerfile base images are tag-pinned, not digest-pinned. | **Blocker** for container release; **Conditional** if explicitly scoped out for binary-only release | Build and smoke-test the image in a Docker-enabled environment; pin base images by digest; verify container metadata, SBOM, digest, and provenance/signature. |
| RB-05 | Signing and build provenance were not executed or verified. Local RC has no checksum bundle or GitHub attestations, and `--strict` fails closed because tools are absent. | **Blocker** for a signed/attested release; **Conditional** only if release makes no authenticity claim | Run the release workflow on a reviewed commit/tag, then verify cosign signature and GitHub attestations with `--strict`. |
| RB-06 | Only macOS arm64 runtime behavior was tested. Linux amd64/arm64, macOS amd64, and Windows amd64 binaries were cross-compiled but not executed. | **Conditional blocker** for claiming runtime support for all five targets | Add or run runtime CI jobs for those targets, or clearly limit release support claims to compiled artifacts and host-verified macOS arm64. |
| RB-07 | Deployment manifests are static templates with placeholder/tag-pinned images (`watchman:0.0.0-dev`, `watchman:local`, `busybox:1.38.0`) and were not tested on a live Kubernetes cluster or Compose runtime. | **Blocker** for production deployment readiness; static render passes | Pin deployment image digests, wire the release image reference, and run live deployment/NetworkPolicy/storage/probe checks in a test environment. |

## 4. Non-blocking observations and limitations

- `README.md` still documents source builds only; add a binary release download/install section when publication is approved. The binary itself can generate configuration with `watchman generate config --preset balanced`, so this is a documentation gap rather than a binary defect.
- `docs/artifact-verification.md` contains a stale duplicate sentence saying non-strict mode checks only checksums and SBOM structure; the script also checks build-info, release manifest, and dependency inventory. Fix with RB-03.
- SBOM validation is structural and checks identity, revision, and components; it is not full CycloneDX schema validation, license review, or a safety certification.
- The local RC is unsigned and unattested. It must not be presented as a signed release artifact.
- The local snapshot commit exists only in the temporary snapshot directory; it is not in repository history.
- No live remote evidence sink, SIEM, Kubernetes cluster, or non-host platform runtime was tested in this phase.
- `watchman scan` and `watchman explain` returning nonzero on detected findings is expected security behavior; `watchman test` returned 0 with 12/12 passes.

## 5. Final assessment

The candidate build proves the current source can produce a clean, reproducible, correctly versioned five-platform binary set with valid checksums, dependency inventory, release manifest, and structurally valid SBOMs. The macOS arm64 binary also passes the documented basic CLI, configuration, security, signing, evidence, and proxy-startup smoke workflows.

The release is **blocked** by RB-01 through RB-07 until the repository is committed cleanly, owner sign-off is recorded, verification instructions are fixed, container and deployment validation is completed in a suitable environment, signing/provenance is exercised, and platform support claims are aligned with actual runtime evidence.

No Git tag was created. No artifact was published. No GitHub release was created. Work stops with this report.
