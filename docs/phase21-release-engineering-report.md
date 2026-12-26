# Phase 21 — Reproducible Builds, Artifact Integrity and Release Engineering Report

Date: 2026-12-26

Scope: release workflow review, clean-revision build validation, SBOM checks,
signing/provenance checks, strict verification, tamper rejection, and release
candidate readiness for WatchmanAI.

**Result: NO RELEASE CANDIDATE PREPARED. DO NOT RELEASE.**

All artifacts produced in this phase are **unsigned validation artifacts** built
with the test version `21.0.0-test`. They are not signed, not attested, and not a
release candidate. No commit, tag, push, release, or package publication was
performed.

## 1. Gate summary

| Gate | Result | Notes |
|------|--------|-------|
| Release workflow inspection | Findings recorded | Static workflow review only; workflow never executed |
| Clean revision validation | PASS for test build | Clean detached clone of `0bd24d18...`; main worktree remains dirty |
| Binary reproducibility | PASS | All five targets matched in `check-reproducibility.sh` and in two full builds |
| Full release artifact reproducibility | **FAIL** | SBOMs, checksums, and manifest differed between builds with separate `GOMODCACHE` paths |
| Version, commit, timestamp, flags, dependency metadata | PASS | Runtime version, embedded strings, build-info, manifest, and inventory checked |
| SHA-256 checksums, archives, manifest consistency | PASS locally | 13 checksums matched; archives and manifest hashes consistent |
| SBOM structure and dependency metadata | PASS with limits | Structural validation only; no vulnerability data in SBOM; license evidence only; not a security or legal audit |
| Cosign signature | **NOT PRESENT / NOT VERIFIED** | No checksum bundle exists; no signed artifact exists |
| GitHub artifact attestations / provenance | **NOT PRESENT / NOT VERIFIED** | Zero release-workflow runs, zero tags, zero releases; local `gh` unauthenticated |
| OCI image build and digest verification | **NOT VERIFIED** | Docker daemon unavailable; no current-head OCI archive generated; workflow container job unrun |
| `verify-release.sh --strict` | **FAIL (exit 1)** | Missing cosign bundle and ten attestation failures |
| Tamper rejection | PASS with two verifier gaps | Modified archive/SBOM/manifest/inventory/build-info and fake bundle rejected; `dirty_tree: true` and checksum omissions passed non-strict mode |
| Release candidate | **NOT PREPARED** | Mandatory gates are not satisfied |

## 2. Exact Git revision and source state

| Item | Observed value |
|------|----------------|
| HEAD commit | `0bd24d1827aee0be5fccc64da41748df40ab0420` |
| Commit subject | `mod:` |
| Commit timestamp | `1798097072` (`2026-12-24T07:24:32Z`; local `2026-12-24T12:54:32+05:30`) |
| Branch | `main`; detached clean clones used for builds |
| Tags | None (GitHub API `tags: 0`; local `git describe` returned `0bd24d1`) |
| Releases | None (GitHub API `releases: 0`) |
| Release workflow runs | `0` (GitHub API total count for `release.yml` is `0`) |
| Main worktree | Dirty, with uncommitted Stage 19/20 edits and untracked reports |
| Validation clones | `/tmp/phase21/src-a` and `/tmp/phase21/src-b`, detached at HEAD, clean |
| Validation version | `21.0.0-test` (test version, not an approved release version) |

The clean clones were verified clean before and after build. They did not
include the uncommitted worktree changes. `HEAD` is therefore a clean,
reviewable revision for validation, but it is not an owner-approved frozen
release revision. The uncommitted worktree changes are:

```text
 M .gitleaks.toml
 M docs/ci-security.md
 M docs/first-release-execution-plan.md
 M docs/known-limitations.md
 M docs/launch-readiness-audit.md
 M docs/platform-support.md
 M docs/public-launch-materials.md
?? docs/phase19-platform-validation-report.md
?? docs/phase20-repository-governance-report.md
```

This report adds only `docs/phase21-release-engineering-report.md` to the
worktree. No source commit, tag, or push was made.

## 3. Build environment

| Component | Observed value |
|-----------|----------------|
| Host | macOS 27.3 (build 26C62), Darwin 27.3.0 arm64, Apple silicon |
| Go toolchain | `go1.26.12 darwin/arm64` (pinned from `Dockerfile` as `GO_IMAGE=golang:1.26.12-bookworm@sha256:...` and enforced by scripts) |
| Python / zlib | Python 3.9.6, zlib 1.2.12 |
| Git | 2.54.0 (Apple Git-157) |
| SBOM tool | `cyclonedx-gomod v1.12.0`, installed by `release-build.sh` via `go install` |
| Temporary verification tools | `cosign v3.1.7`, `gh 2.108.0` (in `/tmp/phase21/bin`, not installed globally) |
| Docker | Unavailable: `docker info` exit 1, daemon socket missing |
| GitHub CLI authentication | Not authenticated locally; `gh` returned exit 4 asking for `gh auth login` or `GH_TOKEN` |

Clean-revision build commands (both builds exited 0):

```bash
# In clean detached clone /tmp/phase21/src-a
./scripts/check-reproducibility.sh

GOCACHE=/tmp/phase21/cache-a GOMODCACHE=/tmp/phase21/modcache-a \
  VERSION=21.0.0-test \
  RELEASE_COMMIT=0bd24d1827aee0be5fccc64da41748df40ab0420 \
  SOURCE_DATE_EPOCH=1798097072 DIST_DIR=/tmp/phase21/dist-a \
  ./scripts/release-build.sh

GOCACHE=/tmp/phase21/cache-b GOMODCACHE=/tmp/phase21/modcache-b \
  VERSION=21.0.0-test \
  RELEASE_COMMIT=0bd24d1827aee0be5fccc64da41748df40ab0420 \
  SOURCE_DATE_EPOCH=1798097072 DIST_DIR=/tmp/phase21/dist-b \
  ./scripts/release-build.sh
```

`release-build.sh` requires a clean tree and refuses a dirty tree unless
`ALLOW_DIRTY=1` is set. Both builds used the clean clones and `SBOM=1` (the
default). `check-reproducibility.sh` used its own fixed test metadata
(`VERSION=9.9.9`, synthetic commit and date).

## 4. Part A — Release workflow inspection

Files inspected:

- `.github/workflows/release.yml`
- `docs/release-engineering.md`
- `docs/reproducible-builds.md`
- `docs/sbom-and-provenance.md`
- `docs/artifact-verification.md`

Static checks: `actionlint` passed on the workflow set during this stage, and
all release/verification scripts passed `bash -n`.

The workflow is structurally complete for a planned release:

- Triggers: push of `v*.*.*` tags and manual `workflow_dispatch` with an
  existing tag input.
- Workflow-level permission is `contents: read`; only `draft-release` receives
  `contents: write`; build/container jobs receive `id-token: write` and
  `attestations: write`.
- `source` job validates tag format, tag-to-commit equality, toolchain
  consistency, tidy/source headers/format/vet, tests, race tests, staticcheck,
  govulncheck, and the binary reproducibility check.
- `build` job builds with `release-build.sh`, creates GitHub artifact
  attestations for archives and SBOMs, installs cosign, keyless-signs the
  checksum file, runs `verify-release.sh --strict`, and uploads `release-bundle`.
- `container` job builds a multi-arch OCI archive, generates a syft SBOM,
  records digests, attests the container files, keyless-signs the container
  digest file, and uploads `container-bundle`.
- `draft-release` is manual-only (`create_draft_release == true`), depends on
  `source` and `build`, and creates a draft release from `release-bundle`.
- Third-party actions are pinned to commit SHAs; Go, staticcheck, govulncheck,
  cyclonedx-gomod, and syft versions are explicit.

Missing or unverified steps identified:

1. **The workflow has never run.** GitHub reports zero `release.yml` runs, zero
   tags, and zero releases. Tag validation, source gates, build/sign/attest,
   container build, draft-release creation, and all GitHub-hosted OIDC
   identities are unverified in practice.
2. **Cosign version is not pinned in the workflow.** The
   `sigstore/cosign-installer` action is SHA-pinned, but the step has no
   `cosign-release` input. The installed cosign version can change between
   runs. (Local validation used v3.1.7 only as a temporary tool.)
3. **The reproducibility gate covers binaries only.** The source job runs
   `check-reproducibility.sh`, which compares binaries from two temporary source
   trees and `GOCACHE` directories. It does not compare archives, SBOMs,
   checksums, or the final manifest. The full-build test below found that SBOMs
   and manifests can change even when every binary and archive matches.
4. **Attestation verification is not bound to the expected signer workflow or
   source commit.** `verify-release.sh` calls
   `gh attestation verify "$artifact" --repo "$repo"` without
   `--signer-workflow`, `--cert-identity` (or equivalent), `--source-digest`,
   or `--source-ref`. It checks that an attestation matches the repository and
   file digest, but does not explicitly constrain the attesting workflow or
   source revision in the command.
5. **Cosign identity policy is broader than the documentation.** The script
   requires the release workflow path, issuer
   `https://token.actions.githubusercontent.com`, and identity regex
   `refs/(tags|heads)/.*`. The docs present the identity as `refs/tags/<tag>`.
   Because `workflow_dispatch` can run from a branch ref, the verifier accepts a
   branch-head identity from the release workflow; the policy should be
   explicit and aligned in code and docs.
6. **The verifier does not enforce `dirty_tree == false`.** The manifest check
   accepts any boolean `dirty_tree`. A metadata tamper with `dirty_tree: true`
   and recomputed checksums passed non-strict verification (see section 9).
   `docs/artifact-verification.md` states a real release must have
   `"dirty_tree": false`, but the script does not reject otherwise.
7. **Checksum-list completeness is not enforced.** The verifier checks every
   listed checksum and required archives/SBOMs, but does not reject an unlisted
   metadata file when the manifest still resolves. Removing one SBOM line from
   `checksums.txt` passed non-strict verification (see section 9).
8. **Container verification is absent.** The container job attests and signs,
   but never runs a strict verification step. `verify-release.sh` has no
   container/OCI branch: it does not check OCI archive presence, container
   digests, container metadata, or container SBOM. `draft-release` downloads
   only `release-bundle`, so `container-bundle` artifacts are not attached to
   the draft release even if it runs.
9. **Draft release and publication paths are unverified.** The draft release
   job has not run. The workflow correctly does not publish a public release,
   push a registry image, or push a tag/package, but those prohibitions are
   exercised only by static review.
10. **Release workflow relies on separate CI for some checks.** The release
    `source` job does not itself run Gitleaks or the full security-assurance
    suite; those remain dependent on separate workflows/repository rulesets and
    tag protection. The workflow docs themselves note tag-protection rules are
    required.
11. **Documentation contradictions remain.**
    - `docs/release-engineering.md:129` says Docker builder/runtime images are
      "pinned by tag; release builds should add digests", while `Dockerfile`
      defaults are digest-pinned and `docs/phase17-deployment-validation-report.md`
      records digest pinning.
    - `docs/reproducible-builds.md:87` says base image tags can move and digest
      pinning is "recommended but not enforced", also contradicted by the
      digest-pinned `Dockerfile`.
    - `docs/reproducible-builds.md:65-68` says two full release builds produced
      identical checksums so every archive, binary, SBOM, and manifest matched.
      That claim did not hold with separate `GOMODCACHE` paths in this stage.
    - `docs/sbom-and-provenance.md:15` says SBOMs are deterministic; SBOMs
      differed only in the embedded tool self-hashes in this stage.
    - `docs/artifact-verification.md` says strict mode fails closed on missing
      checksum file or listed artifact, but does not describe the unlisted-file
      or `dirty_tree` gaps above.

## 5. Part B — Reproducible builds

### 5.1 Clean revision and metadata

- Source revision: `0bd24d1827aee0be5fccc64da41748df40ab0420`.
- Build date: `2026-12-24T07:24:32Z` from commit epoch `1798097072`.
- Clean clones were clean before and after both builds.
- `build-info.txt` records `version: 21.0.0-test`, full `source_revision`,
  `build_date_utc`, `source_date_epoch: 1798097072`,
  `go_toolchain: go1.26.12`, `sbom: cyclonedx-1.6-json`,
  `dirty_tree: no`, and build flags:

  ```text
  -trimpath -buildvcs=false -ldflags="-s -w -X ...Version=21.0.0-test -X ...BuildDate=2026-12-24T07:24:32Z -X ...GitCommit=0bd24d1827aee0be5fccc64da41748df40ab0420 -X ...GoVersion=go1.26.12"
  ```

- Host runtime check (`/tmp/phase21/extract-a/darwin_arm64/watchman version`,
  exit 0):

  ```text
  watchman version 21.0.0-test
    build date: 2026-12-24T07:24:32Z
    git commit: 0bd24d1827aee0be5fccc64da41748df40ab0420
    go version: go1.26.12
  ```

- All five binaries embed the expected strings `21.0.0-test`,
  `0bd24d1827aee0be5fccc64da41748df40ab0420`,
  `2026-12-24T07:24:32Z`, and `go1.26.12`.
- `go version -m` on all five binaries shows Go 1.26.12, `GOOS`/`GOARCH`,
  `GOAMD64=v1` or `GOARM64=v8.0`, `CGO_ENABLED=0`, `-trimpath=true`,
  `-buildmode=exe`, `-compiler=gc`, module path
  `github.com/Sourojitbanerjee/WatchmanAI` at `(devel)`, and no VCS stamping
  (expected from `-buildvcs=false`). It did not expose an `-ldflags` build
  setting for these binaries; version metadata was verified from the runtime
  output, build-info, manifest, and embedded strings instead.
- Binary formats: Linux amd64/arm64 ELF 64-bit, statically linked and stripped;
  macOS amd64/arm64 Mach-O 64-bit; Windows amd64 PE32+ console executable.

### 5.2 Dependency versions

- The dependency inventory (`watchman_21.0.0-test_dependencies.txt`, SHA-256
  `77a82d205404fb9a617a1165b3d29225bc991d24fc58b3666c254081cc66d74e`)
  contains 18 modules from `go list -m all` with Go module sums.
- Runtime-linked modules exposed by `go version -m` are 7 on Unix targets and
  8 on Windows:
  - `github.com/gobwas/httphead@v0.1.0`
  - `github.com/gobwas/ws@v1.5.0`
  - `github.com/inconshreveable/mousetrap@v1.1.0` (Windows only)
  - `github.com/spf13/cobra@v1.10.2`
  - `github.com/spf13/pflag@v1.0.9`
  - `golang.org/x/net@v0.64.0`
  - `golang.org/x/text@v0.44.0`
  - `gopkg.in/yaml.v3@v3.0.1`
- All linked versions match the inventory and per-target SBOMs. The remaining
  inventory entries are build/tool/test modules that are not linked into the
  release binaries.
- `go.mod`/`go.sum` pin module content; the toolchain is pinned to Go 1.26.12.

### 5.3 Timestamps, archives, and reproducibility assumptions

- `SOURCE_DATE_EPOCH=1798097072` produces build date
  `2026-12-24T07:24:32Z`.
- Tar archives contain only `LICENSE`, `NOTICE`, and `watchman`; entries have
  fixed order, mtime equal to the epoch, uid/gid 0, empty owner names, mode
  0644 for documents and 0755 for the binary. Gzip uses the epoch with no
  filename.
- The Windows ZIP contains `LICENSE`, `NOTICE`, and `watchman.exe` with fixed
  1980-01-01 timestamps and fixed modes.
- Assumptions required for binary reproducibility: Go 1.26.12, locks from
  `go.mod`/`go.sum`, `CGO_ENABLED=0`, empty `GOFLAGS`, `-trimpath`,
  `-buildvcs=false`, fixed `-ldflags`, fixed `VERSION`, `RELEASE_COMMIT`, and
  `SOURCE_DATE_EPOCH`, and a clean tree.
- Additional assumption for full artifact reproducibility: the SBOM tool and
  its output must also be deterministic. This assumption failed (below).

### 5.4 Reproducibility results

`check-reproducibility.sh` passed for all five targets (exit 0):

| Target | Hash A = Hash B |
|--------|-----------------|
| darwin/arm64 | `d7949e60c72533e02a030029b5d8d3a88308d049617669d30d1265308b802301` |
| darwin/amd64 | `12f686f485b2a4f40ec7625d36bd91f781174fb9d4294ee957523438550898fa` |
| linux/amd64 | `8a6dd01fa21a3a5b05828428489796574250c72af044746fc74e60c739d15a9b` |
| linux/arm64 | `d6a77411b5bcc81fc9d9a52ba4785cdf9e23875dfcb39fa1272f30f4462db076` |
| windows/amd64 | `e2cdcdf4191c5463ee3006ddd6130e552252a192816a5404cf2663f3b339700f` |

Full builds A and B (`VERSION=21.0.0-test`, separate `GOCACHE` and
`GOMODCACHE`):

- **PASS:** all five platform archives were byte-identical.
- **PASS:** binaries, build-info, dependency inventory, archive contents, and
  build metadata matched.
- **FAIL:** all five SBOM files differed. The only JSON difference in every
  target was under `metadata.tools[0].hashes` (the cyclonedx-gomod tool's five
  self-hashes).
- **FAIL:** `checksums.txt` differed on the five SBOM entries and the manifest;
  the release manifest differed on all five `sbom_sha256` values.
  Manifest A SHA-256: `58b897589ea5f61ab75aa58b0eb9c522aea9cb055228ac09028d8d4f6dc7b040`.
  Manifest B SHA-256: `aed0de407fffb9b5f3ee1bb8bf00518f59167a4bb61dcec06ec7ce0398965eec`.
- **Root cause proven:** installing `cyclonedx-gomod v1.12.0` with identical
  `GOCACHE` but different `GOMODCACHE` paths produced tool binaries with
  different SHA-256 hashes (`d44be9f5...` for `modcache-a` versus `9b936153...`
  for `modcache-b`). Two installs with the same `GOMODCACHE` and different
  `GOCACHE` matched (`d44be9f5...`). Adding `-trimpath` to the tool install did
  not normalize the hash (`82346c92...`). Each SBOM embeds its own tool binary
  hashes, so `checksums.txt` and the manifest inherit the difference.

Therefore **release binaries and archives are reproducible, but the complete
release artifact set is not reproducible across module-cache paths/machines**.
The documented claim that every archive, binary, SBOM, manifest, and dependency
inventory matched is not true under this clean-build test. This is a mandatory
gate failure.

## 6. Artifact inventory (Build A — unsigned validation artifacts)

All artifacts use `VERSION=21.0.0-test`; these are not release candidate files.

| Target | Archive | Archive SHA-256 | SBOM SHA-256 (Build A) |
|--------|---------|-----------------|------------------------|
| darwin/arm64 | `watchman_21.0.0-test_darwin_arm64.tar.gz` | `bc413b5de99cbe10c1ace0a4973ab0ed57f73c35eec64c9e02aa5e83d273c531` | `e41fe30365847cfc64a81b07bc3711df438240d2d009eb84942f36c0c52d72b6` |
| darwin/amd64 | `watchman_21.0.0-test_darwin_amd64.tar.gz` | `dc177890de36c15418b79bc796da3da77437d86f9baab8324bf67c85a366a515` | `aff6c23e1ad18b195973d01da4e042d2214582fc15e37ffbb3597f5760dee5ce` |
| linux/amd64 | `watchman_21.0.0-test_linux_amd64.tar.gz` | `78d1d6a528bdd6b841de408078fd98700e20c80f3f6907d9423e6b2acf07c03c` | `dc50755d9612e0bac2edcf94b95aeaeef2d437ff4ed17a79aada2c7af9319c91` |
| linux/arm64 | `watchman_21.0.0-test_linux_arm64.tar.gz` | `d0275d962daf5ea1dab9861da3aa4f140a2376ffcbc36ca5ed0d338ea0f6e99f` | `fac11dc25f41b842ee1a8ec9fce709398867a3455c40feb79515f03330e54130` |
| windows/amd64 | `watchman_21.0.0-test_windows_amd64.zip` | `d18801d94f2570f45fc0088b825aa19232e4c9e8d7a2b311e047cce15f157b12` | `1473d00106be68bd438abf876446350b966a37e4b0929e170df4fa360e54e531` |

Metadata and additional files:

| File | SHA-256 |
|------|---------|
| `watchman_21.0.0-test_build-info.txt` | `cc606efd19619dd0c42ba712c677b9873b189dd097e7afce880c00530418cdcd` |
| `watchman_21.0.0-test_dependencies.txt` | `77a82d205404fb9a617a1165b3d29225bc991d24fc58b3666c254081cc66d74e` |
| `watchman_21.0.0-test_release-manifest.json` | `58b897589ea5f61ab75aa58b0eb9c522aea9cb055228ac09028d8d4f6dc7b040` |
| `watchman_21.0.0-test_checksums.txt` | Covers 13 files (build-info, dependencies, manifest, 5 archives, 5 SBOMs) |

Build B SBOM SHA-256 values (all differ from Build A):

| Target | SBOM SHA-256 (Build B) |
|--------|------------------------|
| darwin/arm64 | `7168932156b192f43413436bf8cb948fa8d5d88261bec8a752df194b27993193` |
| darwin/amd64 | `965a135da7030c5ff8a5b08013cc561503464ad885270dbd8db238584b840f4d` |
| linux/amd64 | `c815a9cf370d550e8ba732162c72fe10e0f9a6889f63961b4721892ef8f1f1cb` |
| linux/arm64 | `b7aa6ec8109b627f2f49f73916fc7dbef3ab74f9d6b0e4ea77f651d5a0d5899e` |
| windows/amd64 | `37def617bb978eb4123d48aebb1c8cb463e0c9a769b0b42bae21084022aa55e2` |

Artifact integrity checks:

- All 13 checksum entries passed locally in both build directories.
- Manifest `archive_sha256`, `sbom_sha256`, and `dependencies_sha256` values
  matched the actual files in each build directory.
- Archives contain only `LICENSE`, `NOTICE`, and the binary; no configs,
  evidence, keys, corpus files, or secrets were found in the archive listings.
- No `.bundle` file, signature, or attestation exists in either output
  directory.

## 7. Part C — SBOM results

Generation: one CycloneDX 1.6 JSON SBOM per platform target, produced by
`cyclonedx-gomod v1.12.0` with `-licenses -notimestamp -noserial`, then
augmented by `release-build.sh` with `metadata.component.version`,
`watchman:source_revision`, and `watchman:build_version`.

Structural and metadata validation results:

- All five SBOMs parse as JSON and are CycloneDX 1.6 documents with the expected
  version and source revision properties.
- Component counts: 7 on each Unix target; 8 on Windows (adds
  `github.com/inconshreveable/mousetrap` because of Windows build constraints).
- Every runtime-linked module from `go version -m` appears in the matching SBOM,
  and every SBOM component appears in the 18-module inventory. No linked module
  is missing, and there are no component version mismatches against the
  inventory.
- Direct requirements from `go.mod` (including `ws`, `cobra`, `x/net`,
  `x/text`, and `yaml.v3`) and transitive runtime dependencies (`httphead`,
  `pflag`, and Windows-only `mousetrap`) are represented.
- Component purls include matching `goos`/`goarch` target qualifiers and
  versions; main component purl includes target qualifiers, type, and
  `#cmd/watchman`; metadata build-environment properties record Go version,
  `GOOS`, `GOARCH`, and `CGO_ENABLED=0`.
- Each SBOM has a dependency graph (8 entries on Unix, 9 on Windows); all
  `dependsOn` references resolve to known refs.
- Each commodity component has one recorded hash entry.
- No timestamp and no serial number are present; however, SBOMs still differ
  between Build A and Build B only because of `metadata.tools[0].hashes` (tool
  self-hashes). This means the "no timestamp/no serial, so deterministic"
  argument is incomplete (see section 5.4).
- Manifest association: each SBOM is paired with its archive and hashes in the
  release manifest. In the unsigned Build A set, manifest and SBOM hashes were
  internally consistent.

License metadata:

- Licenses are recorded under `components[].evidence.licenses` (not as asserted
  `components[].licenses`). Every component has evidence licenses; none are
  missing.
- Unix targets: 2 MIT, 2 Apache-2.0, 3 BSD-3-Clause.
  - `github.com/gobwas/httphead@v0.1.0`: MIT
  - `github.com/gobwas/ws@v1.5.0`: MIT
  - `github.com/spf13/cobra@v1.10.2`: Apache-2.0
  - `github.com/spf13/pflag@v1.0.9`: BSD-3-Clause
  - `golang.org/x/net@v0.64.0`: BSD-3-Clause
  - `golang.org/x/text@v0.44.0`: BSD-3-Clause
  - `gopkg.in/yaml.v3@v3.0.1`: Apache-2.0
- Windows adds `github.com/inconshreveable/mousetrap@v1.1.0`: Apache-2.0.
- These are tool-detected evidence labels. They were not independently validated
  as a legal/license audit, and the verifier does not enforce CycloneDX schema
  validation or license completeness.

Vulnerability information:

- The SBOM documents have no `vulnerabilities` field. They do not contain
  vulnerability scan results.
- A source scan of the clean revision with `govulncheck@v1.9.0` (exit 0) found:
  - 0 vulnerabilities called by the code;
  - 0 package-level vulnerabilities beyond symbol results;
  - **1 module-level vulnerability not called**:
    `GO-2026-7150`, "Unbounded decompression memory amplification in
    github.com/gobwas/ws/wsflate", found in `github.com/gobwas/ws@v1.5.0`, fixed
    in `github.com/gobwas/ws@v1.6.0`.
- This scan is not proof that the code is safe, and it does not cover container
  base images, SBOM completeness, or license obligations. Structural SBOM
  validation is **not** a complete security audit.

## 8. Part D — Signing and provenance

### 8.1 SHA-256 checksums, archives, and manifest

- Local SHA-256 validation passed for all 13 files in Build A.
- Release manifest structure, artifact hashes, source revision, version,
  toolchain, and dependency-inventory hash validated locally.
- Archive integrity and metadata (contents, modes, ownership, timestamps) were
  inspected and matched the deterministic packing rules.
- **These results prove only local integrity against the local checksum list.
  They do not prove authenticity.** No local artifact is signed or attested.

### 8.2 Cosign signatures

- **No cosign signature or `.bundle` exists.** Neither Build A nor Build B has
  `watchman_21.0.0-test_checksums.txt.bundle`.
- Manual verification attempt with the documented identity/issuer failed:
  `cosign verify-blob` with bundle
  `watchman_21.0.0-test_checksums.txt.bundle`, identity regexp for
  `https://github.com/Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml@refs/tags/.*`,
  and issuer `https://token.actions.githubusercontent.com` returned exit 1:
  `open ...checksums.txt.bundle: no such file or directory`.
- A fabricated `{}` bundle was rejected by `verify-release.sh --strict`:
  `cosign signature verification failed for the checksum file` (exit 1).
- **Result: signature validation not possible because no signed artifacts
  exist.** Do not describe these artifacts as signed.

### 8.3 GitHub artifact attestations and provenance

- GitHub public state checked on 2026-12-26: zero releases, zero tags, zero
  `release.yml` workflow runs total. Therefore no artifact attestations or
  build provenance exist for any Watchman release artifact.
- Manual `gh attestation verify` on the Linux archive using the expected
  workflow and source binding (`--repo Sourojitbanerjee/WatchmanAI
  --signer-workflow Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml
  --source-digest 0bd24d18...`) returned exit 4: `To get started with GitHub
  CLI, please run: gh auth login`. This is also a local tooling limitation
  (no GitHub token); even with authentication there is no release-workflow run
  or attestation to verify.
- Running `verify-release.sh --strict` with temporary `cosign` and `gh` on PATH
  reported `attestation verification failed` for all five archives and all five
  platform SBOMs (10 failures).
- The workflow defines `actions/attest-build-provenance v4.2.2` with subject
  paths for archives and SBOMs, and a container job that would attest container
  archive, SBOM, metadata, and digest file. These steps are unexecuted and
  unverified.
- The manual verification instructions in `docs/sbom-and-provenance.md` and
  `docs/artifact-verification.md` use only `--repo` and rely on visual
  inspection of workflow/commit output; they do not pin `--signer-workflow` or
  `--source-digest`. The verifier script likewise does not bind those fields.
- **Result: attestation/provenance validation not possible; no provenance
  exists.** Do not describe these artifacts as attested.

### 8.4 OCI image digest verification

- Docker daemon is not available on the host (`docker info` exit 1:
  `failed to connect to the docker API at
  unix:///Users/sourojitbanerjee/.docker/run/docker.sock ... no such file or
  directory`).
- No current-head OCI archive, container SBOM, container metadata, or container
  digest file was built or verified locally in this stage.
- `verify-release.sh` has no container/OCI verification mode.
- The release workflow's `container` job has never run. Its OCI digest
  verification, syft container SBOM, container attestations, and container
  cosign signature therefore remain unverified.
- `docs/phase17-deployment-validation-report.md` records a previous local
  Stage 17 OCI build and digests at a different dirty revision (`3dd9de...`).
  That historical validation does not verify the current HEAD and is not signed
  or attested.
- **Result: OCI digest verification not performed; container gate blocked.**

## 9. Part E — Strict verification and tamper tests

Actual supported verifier options were used: `--dir`, `--version`, `--repo`,
`--commit`, and `--strict`.

Command used for strict validation against the clean-head Build A copy:

```bash
./scripts/verify-release.sh \
  --dir /tmp/phase21/dist-a \
  --version 21.0.0-test \
  --repo Sourojitbanerjee/WatchmanAI \
  --commit 0bd24d1827aee0be5fccc64da41748df40ab0420 \
  --strict
```

| Test | Exit | Observed result |
|------|------|-----------------|
| Non-strict, untampered dist-a | 0 | `verify-release: OK (checksums, manifest, dependencies, SBOM; authenticity not checked without --strict)` |
| Strict, no `cosign`/`gh` on PATH | 1 | `strict mode requires cosign on PATH`; `strict mode requires the GitHub CLI (gh)`; FAILED |
| Strict, temporary tools on PATH | 1 | `strict mode requires ...checksums.txt.bundle`; 10 `attestation verification failed` lines (5 archives + 5 SBOMs); FAILED |
| Manual cosign with correct identity/issuer | 1 | Missing bundle file |
| Manual `gh attestation verify` with `--signer-workflow` and `--source-digest` | 4 | `gh` requires authentication (`gh auth login` or `GH_TOKEN`) |
| Fake checksum bundle (`{}`) with strict | 1 | `cosign signature verification failed for the checksum file`; all 10 attestation checks failed; FAILED |
| Tampered archive (append byte) | 1 | Checksum mismatch and manifest archive hash mismatch; FAILED |
| Tampered SBOM (append space) | 1 | Checksum mismatch and manifest SBOM hash mismatch; FAILED |
| Tampered manifest (version changed) | 1 | Checksum mismatch and release manifest version mismatch; FAILED |
| Tampered dependency inventory (append line) | 1 | Checksum mismatch and dependency inventory hash mismatch; FAILED |
| Tampered build-info (version changed) | 1 | Checksum mismatch and build metadata version mismatch; FAILED |
| `dirty_tree: true` in manifest/build-info with recomputed checksums | **0** | **GAP:** passed non-strict verification (`dirty_tree` accepted as any boolean) |
| Removed one SBOM line from checksums file | **0** | **GAP:** passed non-strict verification (checksum-list completeness not enforced) |

Strict verification correctly fails closed when evidence is absent or malformed,
and tampered artifact bytes are rejected. However, **strict verification cannot
pass for these local artifacts because there is no cosign bundle and no
GitHub attestation**, and it was not possible to verify a real signing identity
or issuer end-to-end. The script accepts `refs/(tags|heads)/.*` for the
workflow identity and does not constrain the attestation signer workflow or
source digest, so even a future strict pass should not be treated as complete
identity binding until those checks are tightened.

## 10. Remaining blockers

1. **Full release artifact reproducibility fails (mandatory gate).** SBOMs
   embed the self-hash of the locally installed `cyclonedx-gomod` binary, which
   changes with `GOMODCACHE` path. Consequently SBOM hashes, `checksums.txt`,
   and the manifest are not reproducible across independent caches/machines.
   Fix `scripts/release-build.sh` (for example normalize/remove tool self-hash
   metadata or use a fixed prebuilt tool with a verified digest), then add a
   full-artifact reproducibility test to CI and correct the documentation
   claims at `docs/reproducible-builds.md:65-68` and
   `docs/sbom-and-provenance.md:15`.
2. **No owner-approved frozen release revision or tag.** The main worktree is
   dirty with uncommitted Stage 19/20 changes; `HEAD` is only the validation
   revision and artifacts use the test version `21.0.0-test`. A release needs an
   authorized, clean, frozen commit and tag; do not reuse these validation
   artifacts.
3. **Release workflow has never executed.** There are no tags, releases, or
   release-workflow runs, so no cosign bundle, GitHub attestation, container
   artifact, or draft release exists. A GitHub-hosted release run is required
   to produce signed evidence; local `gh` also needs authentication for
   verification.
4. **Verifier and workflow identity-binding gaps.** `verify-release.sh` must
   enforce `dirty_tree == false`, checksum-list completeness, exact cosign
   identity/issuer policy, and `gh attestation verify --signer-workflow` plus
   `--source-digest`/`--source-ref` (or equivalent). Code and docs must agree on
   tags-only identity versus branch refs.
5. **Container/OCI gate is unverified.** Docker is unavailable, no current OCI
   archive/digest/metadata/SBOM exists, and the workflow container job has no
   verification step. The container bundle is also excluded from the draft
   release job. Build and strictly verify OCI artifacts on a Docker-capable
   runner before release.
6. **Tool and documentation hygiene.** Pin the cosign version installed in
   `release.yml` (the installer action currently has no `cosign-release`
   input). Resolve the stale Docker digest-pinning statements at
   `docs/release-engineering.md:129` and `docs/reproducible-builds.md:87`
   against the digest-pinned `Dockerfile` and Stage 17 report. Document the
   actual non-strict verifier limits and release-workflow prerequisites
   (Gitleaks/security-assurance and tag protection).
7. **Dependency advisory remains module-level unreachable.** `govulncheck`
   reports `GO-2026-7150` in `github.com/gobwas/ws@v1.5.0` (fixed in v1.6.0) as
   not called by scanned code. Decide whether to upgrade before release or
   record a reviewed risk acceptance; the SBOM contains no vulnerability data.
8. **Draft-release/publication paths remain unexecuted.** The draft-release job
   is manual-only and has not run; no public release, package publication, or
   release tag has been created or pushed. Do not publish until the blockers
   above are closed and the owner authorizes the release tag/build.

## 11. Release recommendation

**NOT READY — DO NOT RELEASE. No release candidate was prepared.**

The local validation artifacts are unsigned and unattested. They have
reproducible binaries and archives, consistent checksums, structural SBOMs, and
correct build metadata, but the mandatory full-artifact reproducibility gate
failed, strict verification failed closed, no signed or attested evidence
exists, the container/OCI gate is unverified, and no authorized frozen release
revision/tag exists.

Minimum path to a release candidate:

1. Fix SBOM tool determinism or normalize tool self-hash metadata, and add a
   full release-artifact reproducibility check.
2. Tighten `verify-release.sh` and workflow verification identity binding; fix
   stale release documentation and pin the cosign version.
3. Commit and freeze an owner-approved clean release revision and tag.
4. Run the GitHub release workflow on a GitHub-hosted runner to produce the
   cosign bundle, artifact attestations, and container artifacts; then run
   strict verification against those artifacts (including OCI digest checks)
   using the documented identity and GitHub OIDC issuer.
5. Resolve or formally accept the module-level vulnerability advisory and
   complete human review of SBOM license evidence.

Temporary validation data under `/tmp/phase21` was removed after this report was
written. No files outside this report were changed by Stage 21.
