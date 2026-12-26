# Watchman First Public Release Execution Plan (Phase 14.3)

- Date prepared: 2026-12-22.
- Status: **review-only plan; blocked pending explicit project-owner approval**.
- Proposed version: **v0.1.0**.
- Proposed release title: **Watchman v0.1.0 — Open-source security boundary for AI agents**.
- Launch readiness report: **NOT READY**. See [Launch Readiness Audit](launch-readiness-audit.md).
- Publication status: no commit, tag, GitHub release, container image, package, or announcement was created.
- Repository audit note: the verification counts and tool availability below are a 2026-12-22 snapshot. See [Repository governance report](phase20-repository-governance-report.md) for the Stage 20 audit.

## 1. Verification of the Approved Candidate and Launch Audit

### Verified current state

| Check | Result |
|---|---|
| Launch-readiness decision | **NOT READY**; owner approval not granted. |
| Phase 9.4 owner sign-off | Blank. R-01 (direct child/unproxied network bypass) and R-02 (opaque HTTPS without TLS interception) are not accepted. |
| Current branch and baseline commit | `main` at `f5469ea53335cb2c2bd96e9d186a80cc085c7c9b`. |
| Working tree | Dirty: 46 entries, 26 modified and 20 untracked (including this plan). |
| Release tags | None. |
| Phase 10.4 candidate snapshot | `2a39a53d95bb391a6639f98403b527a4fb454033` is absent from the repository Git object database. It was a temporary snapshot, not an approved repository commit. |
| Release build on current tree | Rejected with exit code 1: working tree is dirty. |
| Release script syntax | `scripts/release-build.sh` and `scripts/verify-release.sh` pass `bash -n`. |
| Release workflow YAML | Parses as valid YAML. |
| Release artifacts | `watchman`, `dist/`, and `build/` are absent. |
| Local release tools | `cosign`, `gh`, and `gitleaks` are not installed. Docker daemon is unavailable. |

### Verification result

There is **no approved release candidate or approved source revision** to certify. The Phase 10.4 candidate was unapproved and came from a temporary snapshot. The current tree is dirty and has no owner sign-off. Therefore:

- No artifact can be verified as matching an approved source revision.
- No final SHA-256 checksum file, final SBOM set, or build provenance record can be produced for a release.
- No final artifacts should be generated, tagged, or published until the owner freezes and approves a clean commit.

### Requirements for an approved source revision

Before artifacts are built, all of these must be true:

1. The owner records explicit acceptance of the release scope and the High architectural risks R-01 and R-02 with deployment guardrails, or blocks the release for architectural work.
2. The owner approves a clean, reviewed commit as `<APPROVED_COMMIT>`.
3. The working tree is clean at `<APPROVED_COMMIT>`.
4. The version is approved as `v0.1.0`, or changed by the owner before the tag is created.
5. The release tag points to `<APPROVED_COMMIT>` and is created only after approval.
6. The release workflow runs from that tag and validates that the tag commit equals the checked-out commit.

The tag and release checks are enforced by `.github/workflows/release.yml`. The build manifest, build-info file, binary version output, and SBOM properties must all report version `0.1.0`, source revision `<APPROVED_COMMIT>`, and `dirty_tree: false`.

## 2. Proposed Semantic Version and Release Title

- **Semantic version:** `v0.1.0`.
- **Artifact version string:** `0.1.0` (the release script removes the leading `v`).
- **Release title:** `Watchman v0.1.0 — Open-source security boundary for AI agents`.

Rationale: this is the first public release. Watchman is pre-1.0 and has no established compatibility promise for policy, CLI, configuration, or evidence format. A `0.x` version is accurate. If the owner wants a pre-release gate first, `v0.1.0-rc.1` is allowed by the versioning rules, but this plan assumes the final release version is `v0.1.0`.

## 3. Release Notes (Draft for v0.1.0)

**Release date:** to be set when the owner approves publication.  
**Version:** `v0.1.0`.

**Review status:** Draft only. Update the changelog to a dated `0.1.0` section and have the owner approve the final notes before publication. Full public copy is in [Public Launch Materials §3](public-launch-materials.md#3-release-notes-draft).

### Summary

Watchman is an open-source, Go-based security boundary for AI agents. It mediates supported network and agent-tool traffic, applies detection and policy, records signed evidence, and provides containment controls. It is licensed under Apache License 2.0.

### Highlights

- HTTP fetch proxy, forward HTTP proxy, CONNECT handling, optional TLS interception, WebSocket mediation, and SSE streaming inspection.
- MCP mediation over stdio, Streamable HTTP/SSE, and WebSocket, plus supported A2A message inspection.
- SSRF and destination checks with DNS validation and pinned dialing, DLP and redaction, prompt-injection pattern checks, canary tokens, hidden Unicode and file scanning, and skill scanning.
- Policy enforcement with immutable safety-floor rules, single-use approvals, global and scoped kill switches, containment, and supervised subprocess execution.
- Ed25519-signed receipts, hash-chained flight-recorder records, offline evidence verification and export, and optional remote evidence delivery.
- Seven configuration presets, strict YAML validation, deterministic self-test vectors, and a local MCP demonstration.
- Docker, Compose, Kubernetes, CI, fuzzing, security-assurance, and release-build assets.

### Security fixes and hardening in this release

- Fixed the response-scanning exemption issue where `response_scanning.exempt_domains` could bypass immutable core prompt-injection patterns.
- Hardened the MCP HTTP listener: non-loopback binds require a bearer token file, unapproved `Host` headers are rejected, and unconfigured cross-origin browser requests are rejected.
- Changed the default evidence failure policy to `fail_closed`.
- Enabled MCP input and tool scanning by default. Optional MCP controls print a startup warning when disabled.
- Made MCP bearer-token comparison constant-time.
- Added adversarial regression tests and expanded scheduled fuzz coverage to all 32 fuzz targets.

### Release assets

The planned asset list is in section 4. Download links, checksums, and signatures must be added only after the release workflow runs on the approved tag. No release assets exist yet.

### Known limitations

- Direct child-process or unproxied network traffic is not mediated. Use network namespaces, container egress policy, firewall rules, or Kubernetes NetworkPolicy to force traffic through Watchman.
- Opaque HTTPS CONNECT traffic is not inspected unless TLS interception or a trusted TLS-terminating gateway is enabled.
- Prompt-injection and DLP detection are pattern- and heuristic-based. They can miss new or transformed payloads and can produce false positives.
- Streaming inspection has a bounded window, and content already forwarded cannot be retracted.
- Remote evidence delivery does not prove receiver-side retention or immutability.
- Container and Kubernetes runtime behavior was validated in Stage 17 on Linux
  arm64 hosts and a single-node kind cluster. Linux amd64 container runtime,
  Windows runtime behavior, and the GitHub-hosted release signing path remain
  unvalidated.
- No independent external security audit has been performed.

The full register is in [Known Limitations](known-limitations.md). Include the deployment guardrails for R-01 and R-02 in the final notes.

### Verification and release status

Local checks in the authoring environment passed for security assurance, race tests, integration tests, reproducibility checks, configuration validation, documentation links, and the local demonstration. These are local results. The signed release workflow, strict artifact verification, and Linux amd64 container runtime validation remain open release gates; Stage 17 recorded Linux arm64 container and single-node kind results.

## 4. Binary Artifact List

The binary artifacts must be produced by `.github/workflows/release.yml` from the approved tag and commit. No final artifacts exist yet.

### Platform archives

| Target | Archive | Contents |
|---|---|---|
| Linux amd64 | `watchman_0.1.0_linux_amd64.tar.gz` | `watchman`, `LICENSE`, `NOTICE` |
| Linux arm64 | `watchman_0.1.0_linux_arm64.tar.gz` | `watchman`, `LICENSE`, `NOTICE` |
| macOS amd64 | `watchman_0.1.0_darwin_amd64.tar.gz` | `watchman`, `LICENSE`, `NOTICE` |
| macOS arm64 | `watchman_0.1.0_darwin_arm64.tar.gz` | `watchman`, `LICENSE`, `NOTICE` |
| Windows amd64 | `watchman_0.1.0_windows_amd64.zip` | `watchman.exe`, `LICENSE`, `NOTICE` |

Archives are deterministic. Unix files use mode `0755` for `watchman` and `0644` for license and notice files. The binary is built with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, and fixed linker flags.

### Metadata and integrity files

- `watchman_0.1.0_<target>.cdx.json` — one CycloneDX 1.6 SBOM per target (five files total).
- `watchman_0.1.0_checksums.txt` — sorted SHA-256 list covering the archives, SBOMs, build-info, dependency inventory, and release manifest.
- `watchman_0.1.0_checksums.txt.bundle` — keyless cosign bundle for the checksum file, produced in CI.
- `watchman_0.1.0_build-info.txt` — version, source revision, build date, epoch, Go toolchain, build flags, SBOM setting, and dirty-tree flag.
- `watchman_0.1.0_dependencies.txt` — Go module dependency inventory with source revision and toolchain.
- `watchman_0.1.0_release-manifest.json` — version, source revision, build metadata, artifact names and SHA-256 hashes, and dependency inventory hash.

### Generation status

**Not generated.** Final binaries, checksums, SBOMs, and metadata must be built from the clean approved commit. Do not use local test builds as release artifacts.

## 5. SHA-256 Checksum File, SBOM, and Build Provenance

### SHA-256 checksum file

- Planned path: `watchman_0.1.0_checksums.txt`.
- Generator: `scripts/release-build.sh`.
- Coverage: the five platform archives, five per-target SBOMs, build-info, dependency inventory, and release manifest.
- CI adds `watchman_0.1.0_checksums.txt.bundle` by signing the checksum file with keyless cosign.
- Status: **not available** until an approved commit is built by the release workflow. Do not hand-edit or synthesize a checksum file for approval.

### SBOM

- Format: CycloneDX 1.6 JSON.
- Tool: `cyclonedx-gomod v1.12.0`, run once per platform target.
- Files: `watchman_0.1.0_darwin_amd64.cdx.json`, `watchman_0.1.0_darwin_arm64.cdx.json`, `watchman_0.1.0_linux_amd64.cdx.json`, `watchman_0.1.0_linux_arm64.cdx.json`, and `watchman_0.1.0_windows_amd64.cdx.json`.
- Each SBOM records the Watchman version, source revision, toolchain, and component licenses where detected. It is deterministic: no timestamp and no serial number.
- Validation is structural: format, version, source revision, and at least one dependency component. It is not full CycloneDX schema validation, legal review, or proof of dependency safety.
- Container SBOM: `watchman_0.1.0_container.cdx.json`, produced with `syft v1.57.0` from the OCI archive in CI.
- Status: **not generated** for the approved release. Container SBOM is **not built or verified** because the Docker daemon is unavailable locally.

### Build provenance

- Mechanism: GitHub artifact attestations using `actions/attest-build-provenance v4.2.2` with keyless Sigstore/OIDC.
- Attested subjects: binary archives, per-target SBOMs, container OCI archive, container SBOM, container metadata, and container digest file.
- Signing: keyless cosign signs the checksum file and the container digest file. No long-lived signing key is stored in the repository; no local attestation exists.
- Status: **not available locally**. It can only be produced by the release workflow from an approved tag on GitHub-hosted runners. Do not describe local artifacts as signed or attested.

## 6. Verification Instructions

These commands apply after the release workflow has produced and, where authorized, published the assets. Replace `<APPROVED_COMMIT>` with the full commit that the owner approved. Download all assets before verification.

```bash
# Checksums (Linux; macOS: download all assets and use shasum -a 256 -c)
sha256sum --ignore-missing -c watchman_0.1.0_checksums.txt

# Strict signature, manifest, SBOM, and provenance verification
./scripts/verify-release.sh \
  --dir ./dist \
  --version 0.1.0 \
  --repo Sourojitbanerjee/WatchmanAI \
  --commit <APPROVED_COMMIT> \
  --strict

# Check the checksum signature identity and issuer
cosign verify-blob \
  --bundle watchman_0.1.0_checksums.txt.bundle \
  --certificate-identity \
    'https://github.com/Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml@refs/tags/v0.1.0' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  watchman_0.1.0_checksums.txt

# Check an archive attestation bound to workflow, tag, and commit
gh attestation verify watchman_0.1.0_linux_amd64.tar.gz \
  --repo Sourojitbanerjee/WatchmanAI \
  --signer-workflow Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0 \
  --source-digest <APPROVED_COMMIT> \
  --predicate-type https://slsa.dev/provenance/v1 \
  --deny-self-hosted-runners

# Confirm embedded build metadata
tar -xzf watchman_0.1.0_linux_amd64.tar.gz
./watchman version
```

Expected version output: version `0.1.0`, commit `<APPROVED_COMMIT>`, build date matching `build-info.txt`, and Go toolchain `go1.26.12`.

Check `watchman_0.1.0_release-manifest.json` and `watchman_0.1.0_build-info.txt` for:

- `source_revision` equals `<APPROVED_COMMIT>`.
- `version` equals `0.1.0`.
- `dirty_tree` is `false`.
- Per-artifact SHA-256 values match the downloaded files.
- SBOM `watchman:source_revision` equals `<APPROVED_COMMIT>`.

Full commands and trust limits are in [Artifact Verification](artifact-verification.md) and [SBOM and Provenance](sbom-and-provenance.md).

## 7. Container Image Information

- **Proposed image tag:** `watchman:0.1.0` (local build tag; not published to a registry).
- **Platforms:** Linux amd64 and Linux arm64, built as one multi-architecture OCI archive.
- **Output files in CI:**
  - `watchman_0.1.0_container_multiarch.oci.tar`
  - `watchman_0.1.0_container.cdx.json`
  - `watchman_0.1.0_container-metadata.json`
  - `watchman_0.1.0_container-digests.txt`
  - `watchman_0.1.0_container-digests.txt.bundle`
- **Base images:** `golang:1.26.12-bookworm` and `gcr.io/distroless/static-debian12:nonroot`. The Dockerfile defaults pin both by multi-architecture index digest; keep them reviewed and digest-pinned before a release that includes container artifacts.
- **Runtime properties:** runs as uid `65532:65532`, read-only root filesystem, no added capabilities, single evidence writer, health check on liveness, ports 8888, 8081, and 9090.
- **Publication:** the release workflow exports an OCI archive only. It does not push to a container registry. Do not publish a container image without separate owner approval and registry verification.
- **Status:** Stage 17 built and runtime-tested the image, Compose, and a single-node kind cluster on Linux arm64; Linux amd64 container runtime was not exercised. The draft-release job in the release workflow downloads only the binary `release-bundle`; container artifacts are a separate workflow artifact. If containers are in scope, attach and verify the container bundle separately; if they are out of scope, state that in the release notes and owner approval.

## 8. Installation Instructions

### Current repository path

The repository currently supports building from source:

```bash
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git
cd WatchmanAI

go build -trimpath -o watchman ./cmd/watchman
./watchman version
```

Use Go 1.26.12 for release and security checks. Validate a starting configuration and run the built-in tests:

```bash
./watchman presets
./watchman generate config --preset balanced -o watchman.yaml
./watchman check --config watchman.yaml
./watchman test --config watchman.yaml --fail-on-gap
```

The balanced preset passes all 12 test vectors. Start the proxy only after reviewing the configuration and the limitations:

```bash
./watchman run --config watchman.yaml --forward --ws
```

### After the first release is approved and assets exist

1. Download all release assets from the approved GitHub Release.
2. Verify checksums, signature, and provenance as shown in section 6.
3. Extract the archive for your platform.
4. Run `./watchman version` and confirm version `0.1.0`, commit `<APPROVED_COMMIT>`, and Go `go1.26.12`.
5. Run `watchman presets`, generate a config, validate it, run the self-test, and review [Known Limitations](known-limitations.md) before routing real traffic.

Do not install an artifact whose checksum, signature, or attestation check fails.

## 9. Known Limitations

The first release must keep these limitations visible in the release notes, README, and installation guidance:

- Direct sockets from `watchman exec`, MCP stdio children, or unproxied processes bypass inspection. Deploy network isolation that forces traffic through Watchman.
- Opaque HTTPS CONNECT payloads are not inspected unless TLS interception is enabled with a trusted CA or a trusted TLS-terminating gateway is used.
- Prompt-injection and DLP detection use patterns and heuristics. They can miss novel or transformed payloads and can produce false positives.
- Streaming inspection covers a bounded window (default 512 bytes). Forwarded content cannot be retracted. Binary WebSocket frames are blocked by default and are not inspected if explicitly allowed.
- Remote evidence delivery does not prove receiver-side retention or immutability. Evidence uses one writer and one Kubernetes replica. A local attacker with the signing key can rewrite the local chain.
- Platform limits: Windows POSIX file modes and ownership checks are not enforced, and the Windows `LockFileEx` and Job Object paths are compiled but not runtime-validated; use NTFS ACLs. Linux Landlock, seccomp, and user namespaces are not applied; `sandbox.network_mode: deny` uses `CLONE_NEWNET` and fails closed without `CAP_SYS_ADMIN`. macOS Seatbelt applies filesystem profiles and an all-or-nothing child network deny, not per-rule network policy; `js/wasm` cannot spawn subprocesses. Stage 19 local runtime checks passed on macOS arm64, Linux arm64 (VM), and Linux amd64 (QEMU); native Linux amd64, macOS amd64, and Windows runtime remain unverified, and CI has no macOS, Windows, or Linux arm64 runtime job.
- Deployment and release limits: Stage 17 validated Docker, Compose, and a single-node kind cluster on Linux arm64; Linux amd64 container runtime, multi-node CNI/storage behavior, and production deployment remain unverified. Base images and the Kubernetes init container are digest-pinned, but the deployment Watchman image reference is a release placeholder. Container images are not claimed reproducible; release signing and attestations have not run on a reviewed tag; SBOM checks are structural; no independent external security audit has been performed.

See [Known Limitations](known-limitations.md), [Platform Support](platform-support.md), [Threat Model](threat-model.md), and the [Security Review Readiness Package](security-review/README.md).

## 10. Rollback and Withdrawal Procedure

### Before publication

- If any gate fails, stop. Do not create or push a tag, publish a release, push an image, or announce the release.
- Keep failed artifacts out of public channels. Record the failed check, source commit, workflow run, and artifact hashes for investigation.
- Fix the issue on a new reviewed commit. Do not amend or reuse a release tag or reuse an old attestation for new bits.
- Obtain owner approval again before rebuilding or publishing.

### After publication

If a release must be withdrawn after publication:

1. **Contain:** stop further announcements and downloads where possible. Mark the GitHub Release as withdrawn or draft, or place a clear warning at the top of the release notes. Preserve logs, workflow runs, artifact hashes, and evidence.
2. **Notify:** if the issue is security-relevant, publish a GitHub security advisory and follow [SECURITY.md](../SECURITY.md). State affected versions, impact, workarounds, and fixed versions. Do not disclose exploit details before a coordinated advisory.
3. **Remove bad artifacts:** withdraw affected release assets and container images from publication channels. Registry image publication is not enabled in this plan; if enabled later, remove or block the affected digest and rotate registry credentials if needed.
4. **Protect identities:** if a signing identity, token, or workflow was compromised, disable the release workflow, revoke affected credentials, and rotate secrets. Old attestations must not be reused for replacement bits.
5. **Replace safely:** build and verify a fixed release from a new reviewed commit and new tag. Run the full release workflow, strict verification, and owner approval again.
6. **Update records:** update `CHANGELOG.md`, release notes, `SECURITY.md`, and advisories. Keep the withdrawal notice visible for users.
7. **Runtime rollback:** stop the affected Watchman instance. Restore the previous approved binary or container image and keep the evidence and queue volumes. Run `watchman evidence verify` after rollback. The older binary must be able to read evidence written by the withdrawn version; if it cannot, preserve the evidence and use a compatible fixed version. For Kubernetes, use `kubectl rollout undo`; for Compose, run the previous approved image/build. Verify health and evidence after rollback.

No rollback is needed now because nothing has been published.

## 11. Final Release Execution Checklist

### Verification status in this phase

- [x] Verified the launch-readiness report says **NOT READY**.
- [x] Verified Phase 9.4 owner sign-off is blank.
- [x] Verified the working tree is dirty: 46 entries, no tag.
- [x] Verified the Phase 10.4 snapshot commit is absent from the repository.
- [x] Verified `scripts/release-build.sh` rejects the current dirty tree.
- [x] Verified release script syntax and release workflow YAML parse.

### Pre-release approval gates (all required)

- [ ] Project owner records explicit acceptance of R-01 and R-02 with deployment guardrails, or rejects release pending architectural work.
- [ ] Project owner approves the release scope: binary-only release or binary plus container; platform support claims; deployment claims.
- [ ] GitHub private vulnerability reporting is enabled and confirmed working.
- [ ] Review, commit, and freeze the complete intended source tree as `<APPROVED_COMMIT>`; working tree is clean.
- [ ] Move `CHANGELOG.md` entries from `Unreleased` to dated `0.1.0`; finalize release notes and release title.
- [ ] Re-run checks from `<APPROVED_COMMIT>` with Go 1.26.12: toolchain, source headers, formatting, tidy, vet, tests, race tests, staticcheck, govulncheck, integration tests, documentation checks, and reproducibility.
- [ ] Decide container and Kubernetes scope; verify digest pins and Linux amd64 container runtime testing if in scope, or state exclusion.
- [ ] Pin deployment image references or document placeholder handling.
- [ ] Project owner approves `<APPROVED_COMMIT>`, `v0.1.0`, release notes, and publication plan.

### Release execution (only after approval)

- [ ] Authorized person creates tag `v0.1.0` on `<APPROVED_COMMIT>`; do not create or push a tag before approval.
- [ ] Run the Release build workflow on the approved tag or dispatch it for the existing tag.
- [ ] Confirm source job validates tag-to-commit equality, Go 1.26.12, tests, race tests, staticcheck, govulncheck, and reproducibility.
- [ ] Confirm binary bundle is built and `dirty_tree` is `false`.
- [ ] Confirm checksums, release manifest, dependency inventory, and five SBOMs match `<APPROVED_COMMIT>` and version `0.1.0`.
- [ ] Confirm checksum signature bundle and GitHub attestations exist and strict verification passes.
- [ ] If containers are in scope, build, smoke-test, attest, sign, and verify the OCI archive, container SBOM, metadata, and digest file; pin base image digests.
- [ ] If containers are out of scope, keep the container bundle out of the public release and state that clearly.
- [ ] Download the release bundle and independently run `verify-release.sh --strict`, cosign verification, attestation checks, and `./watchman version`.
- [ ] Create a draft release first only if the owner authorizes it; attach verified assets; verify release notes, checksum bundle, and asset list.
- [ ] Publish the GitHub Release and any authorized container image only after explicit project-owner approval.
- [ ] Do not announce the release publicly until the owner explicitly approves the announcement.

### Post-publication checks

- [ ] Record the final tag, commit, workflow run, artifact SHA-256 values, signature bundle, and container digest (if applicable).
- [ ] Confirm the private vulnerability reporting path is linked in the release and `SECURITY.md`.
- [ ] Monitor release assets and disclosure channels.
- [ ] Keep the previous approved version and rollback procedure available.
- [ ] Withdraw or roll back immediately if verification, integrity, or security fails.

## 12. Owner Approval Block

- Owner decision: [ ] Approve release execution plan and scope; [ ] Reject or block release.
- Approved source commit: ______________________________
- Approved version and tag: `v0.1.0` / ______________________________
- R-01 and R-02 acceptance with deployment guardrails: ______________________________
- Container and deployment scope: ______________________________
- Private vulnerability reporting confirmed enabled: [ ] Yes [ ] No
- Release notes and title approved: [ ] Yes [ ] No
- Owner name and date: ______________________________

**Stop here until the project owner explicitly approves. Do not create or push a tag, publish a release, publish a container image, or announce the project before that approval.**

## 13. Public Launch Approval Gate Verification (2026-12-22)

- Gate result: **BLOCKED. No explicit owner approval is recorded for any required action.**
- Public actions performed: none. No tag, GitHub release, container image publication, or announcement was created.
- Published version and release URL: none; nothing was published.
- Post-publication verification: not started because publication did not occur.

| # | Required approval | Recorded approval | Evidence |
|---|---|---|---|
| 1 | Exact source revision | **Missing** | No approved commit is recorded. `docs/first-release-execution-plan.md` approval block is blank. HEAD is `f5469ea53335cb2c2bd96e9d186a80cc085c7c9b`; the tree is dirty with 46 entries; the Phase 10 snapshot is absent. |
| 2 | Release version | **Missing** | `v0.1.0` is a proposal only. No owner approval or tag exists; tag count is 0. |
| 3 | Release notes | **Missing** | Release notes are marked as drafts in `docs/public-launch-materials.md` and this plan; approval block is blank. |
| 4 | Binaries and checksums | **Missing** | No binaries or checksum file exist; `watchman`, `dist/`, and `build/` are absent. Approval block is blank. |
| 5 | SBOM and provenance | **Missing** | No SBOM or provenance exists for an approved revision. Release workflow signing and attestation have not run; approval block is blank. |
| 6 | GitHub release | **Missing** | No owner approval is recorded. No tag or release exists; `gh` is not installed and no release publication was attempted. |
| 7 | Container image publication | **Missing** | No owner decision on container scope is recorded. Docker daemon is unavailable; no image was built or published; approval block is blank. |
| 8 | Public announcement | **Missing** | Announcement copy is a draft. No owner approval is recorded, and no public announcement was made. |

## 14. Post-Publication Verification Status

All post-publication checks are pending because publication is blocked:

- [ ] Verify the GitHub release.
- [ ] Verify downloadable artifacts.
- [ ] Verify checksums.
- [ ] Verify installation instructions.
- [ ] Verify release links.
- [ ] Record the published version and release URL.
- [ ] Report any publication failure.

**Current status: no publication occurred. The gate remains blocked until the project owner explicitly approves all applicable items in section 12.**
