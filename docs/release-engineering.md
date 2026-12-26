# Release engineering

Stage 6E defines how Watchman builds, attests, signs, and verifies release
artifacts. Nothing in this stage publishes a release or pushes an image by
default.

See [Platform support](platform-support.md) for the exact verification status of
each OS/architecture and [Versioning](versioning.md) for tag, metadata, and
changelog conventions.

## Supported release targets

| OS | Architecture | Artifact |
|----|--------------|----------|
| Linux | amd64 | `watchman_<VERSION>_linux_amd64.tar.gz` |
| Linux | arm64 | `watchman_<VERSION>_linux_arm64.tar.gz` |
| Windows | amd64 | `watchman_<VERSION>_windows_amd64.zip` |
| macOS | amd64 | `watchman_<VERSION>_darwin_amd64.tar.gz` |
| macOS | arm64 | `watchman_<VERSION>_darwin_arm64.tar.gz` |

JS/WASM compiles in CI but is not a distributable release artifact. Compilation
is verified for all five release targets; runtime verification differs by target
as documented in [Platform support](platform-support.md).

Every release directory also contains:

```text
watchman_<VERSION>_<os>_<arch>[.exe]          (inside the archive)
watchman_<VERSION>_<os>_<arch>.cdx.json       CycloneDX 1.6 SBOM
watchman_<VERSION>_checksums.txt              SHA-256, sorted
watchman_<VERSION>_checksums.txt.bundle       keyless cosign bundle (CI)
watchman_<VERSION>_build-info.txt             version, commit, epoch, flags
watchman_<VERSION>_dependencies.txt           Go module dependency inventory
watchman_<VERSION>_release-manifest.json      per-artifact hashes and build metadata
```

Archives contain the binary, `LICENSE`, and `NOTICE`. Windows archives are ZIP
files and carry the `.exe` extension. No keys, configs, evidence, corpus files,
or secrets are included. The release manifest is generated from the actual
output files and lists each target archive and SBOM with its SHA-256 hash; all
metadata files are covered by the checksum list.

## Build locally

```bash
# Deterministic test build of the current tree (dirty tree allowed for testing)
ALLOW_DIRTY=1 VERSION=1.2.3 RELEASE_COMMIT="$(git rev-parse HEAD)" \
  DIST_DIR=dist ./scripts/release-build.sh

# A real release build requires a clean tree and an explicit version
VERSION=1.2.3 ./scripts/release-build.sh
```

The script pins the Go toolchain from `Dockerfile` (`1.26.12`), requires a clean
tree for real releases, requires a full 40-character commit, builds with
`-trimpath -buildvcs=false` and fixed `-ldflags`, and records the source commit.
It installs `cyclonedx-gomod@v1.12.0` with `go install -trimpath` so the tool
binary hash embedded in each SBOM's `metadata.tools` is reproducible across
independent clean environments; no provenance field is removed.
`scripts/verify-release.sh --strict` rejects `dirty_tree` other than `false`,
missing/duplicate/unexpected checksums or release artifacts, and binds the
cosign identity and GitHub attestations to the exact repository, `release.yml`
workflow, tag ref, source commit, and SLSA provenance predicate. Negative tests
in `scripts/test-verify-release.sh` run in CI and in `make security-assurance`.
For a quick compile check without packaging, use `make cross-build`; it writes
all five target binaries under `build/cross/<os>_<arch>/`.

See [Reproducible builds](reproducible-builds.md) and
[Platform support](platform-support.md).

## Release workflow

`.github/workflows/release.yml` runs on:

- push of a tag that matches `v<semver>`;
- manual dispatch with an existing tag name.

It never runs for a pull request. The jobs are:

| Job | Permissions | Purpose |
|-----|-------------|---------|
| `source` | `contents: read` | Validate tag format, tag-to-commit equality, toolchain, tests, race, govulncheck |
| `build` | `contents: read`, `id-token: write`, `attestations: write` | Build binaries and SBOMs, create provenance attestations, sign the checksum file keyless, verify everything |
| `container` | `contents: read`, `id-token: write`, `attestations: write` | Build a multi-architecture OCI archive (no registry push), container SBOM, digest file, provenance, keyless signature |
| `draft-release` | `contents: write` | Optional, manual only (`create_draft_release`), creates a **draft** release from uploaded artifacts |

The build and publish steps are separate jobs. A normal CI run has no signing
or attestation permissions. Tag pushes upload workflow artifacts only; they do
not create a release.

Protect `v*` tags with a repository ruleset before enabling releases: restrict
who can create or move them, and require the release workflow to run from the
default branch. The workflow rejects tags that are not semver and checks that
the checked-out commit is the tag's commit, but it cannot replace tag
protection.

No step pushes to a container registry, creates a git tag, or publishes a
package. Registry publication and image signing by digest are deliberately
deferred until a later stage with explicit credentials.

## Signing and provenance

- Artifact provenance: GitHub artifact attestations (Sigstore, keyless OIDC),
  one attestation per archive, SBOM, OCI archive, and container digest file.
- Artifact signature: keyless cosign `sign-blob` bundle over the checksum file
  and over the container digest file.
- Identity and issuer to verify:
  - identity: `https://github.com/Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml@refs/tags/<tag>`
  - issuer: `https://token.actions.githubusercontent.com`
- No long-lived signing key exists in this repository.

`docs/artifact-verification.md` has copy-paste verification commands.

## Incident response

**Signing identity compromise.** Keyless signing has no stored key. If a
workflow identity is abused, disable the release workflow, rotate repository
access, revoke the GitHub App/token sessions, and publish an advisory naming the
affected tag and artifact digests. Rebuild from a reviewed commit after the
workflow definition is fixed.

**Dependency compromise.** Pin the fixed version, run `govulncheck`, tests, and
race, then rebuild. Do not reuse old attestations for new bits. Document the
affected versions in the advisory.

**Build runner compromise.** Treat all artifacts from the affected run as
untrusted. Delete the draft release, revoke workflow tokens, rotate any
repository secrets, and rebuild from a clean runner.

**Verification failure after download.** Do not install the artifact. Report the
digest and the failing check.

## Supply-chain review

- All third-party actions are pinned to commit SHAs. The pin table is in
  `docs/ci-security.md`.
- The Docker builder and runtime images are pinned by tag; release builds should
  add digests.
- `go.sum` pins module content. `govulncheck` runs before release.
- SBOMs list direct dependencies with detected licenses. Review any component
  whose license is missing or unusual before release.

## Limitations

- Signing and attestation steps have not been executed from GitHub-hosted
  runners in this environment. Local validation covered complete artifact
  reproducibility, checksums, SBOM structure, tamper/unexpected-file rejection,
  and strict-verifier negative tests using fake `cosign` and `gh` shims; real
  keyless signatures and GitHub attestations were not produced locally.
- Multi-architecture container builds, container SBOMs, and image signature
  verification require a Docker builder and were not run locally.
- Keyless verification depends on GitHub's OIDC issuer and Sigstore public
  infrastructure. Air-gapped verification needs a mirrored trust root and is not
  documented here.
- Signing proves which workflow built an artifact from a commit. It does not
  prove the source code is free of defects.
