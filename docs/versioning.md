# Versioning and release metadata

Watchman uses semantic versioning for release tags and build metadata embedded
in every binary.

## Version format

- Release tags use `vMAJOR.MINOR.PATCH`, for example `v1.2.3`.
- Pre-release tags may use a suffix, for example `v1.2.3-rc.1`.
- Build metadata may use `+`, for example `v1.2.3+build.5`.
- `scripts/release-build.sh` strips a leading `v` for artifact names and
  embedded version strings.
- Development builds without a release tag use `git describe --tags --always
  --dirty` (or `0.0.0-dev.unknown` when git metadata is unavailable). These are
  not release versions.

The repository does not currently contain a release tag. The first release must
be created only after the project owner approves the Phase 9 closure report and
release gates pass.

## Semantic version rules

- **MAJOR:** incompatible security-policy, CLI, configuration, or evidence-format
  changes.
- **MINOR:** backward-compatible features, new platforms, or new controls.
- **PATCH:** backward-compatible bug fixes and security fixes that do not change
  documented policy or interfaces.
- Security fixes must be listed in `CHANGELOG.md` and release notes.
- Removing a supported platform or runtime capability is a breaking change and
  requires a MAJOR release or an explicit project-owner exception.

## Embedded build metadata

Release builds inject all of the following with `-ldflags`:

| Field | Source | Purpose |
|---|---|---|
| `Version` | `VERSION` (semver without leading `v`) | Human and artifact version |
| `GitCommit` | Full 40-character lowercase commit SHA | Exact source identity |
| `BuildDate` | `SOURCE_DATE_EPOCH` or commit timestamp | Reproducible build time |
| `GoVersion` | Dockerfile-pinned Go toolchain | Toolchain traceability |

`watchman version` prints version, build date, git commit, and Go toolchain
version. Development builds without injected metadata use Go build information
when available and clearly remain development versions.

`scripts/release-build.sh` rejects dirty trees unless `ALLOW_DIRTY=1` is set for
a test build, rejects non-semver versions, requires a full 40-character commit,
and records the build inputs in `watchman_<VERSION>_build-info.txt`.

## Changelog convention

Use `CHANGELOG.md` with Keep a Changelog sections: Added, Changed, Deprecated,
Removed, Fixed, Security. Keep unreleased changes under `## [Unreleased]`.
Before creating a release tag, move the entries into a dated version section.
Pull requests that change security controls, supported platforms, configuration,
or evidence formats must update the changelog.

## Supported release artifacts

Release artifacts are built for the targets listed in
[Platform support](platform-support.md). Release builds do not claim runtime
compatibility from compilation alone. See that page for verified and unverified
platform behavior.

## Release authorization

No automatic release, tag creation, registry push, or package publication is
performed by the release workflow. A release requires:

1. A reviewed commit with a clean working tree.
2. A semver tag whose commit matches the reviewed source.
3. Passing CI and release checks with the pinned Go toolchain.
4. Project-owner review of the security closure report and residual risks.

See [Release engineering](release-engineering.md) and
[Artifact verification](artifact-verification.md).
