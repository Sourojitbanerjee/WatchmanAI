# Artifact verification

This page shows how an independent user verifies a Watchman release. Do not run
an artifact whose verification fails.

## 1. Download

Download all release assets from the release page. The checksum list, release
manifest, and verification script cover the complete five-platform set: Linux
amd64/arm64, Windows amd64, and macOS amd64/arm64.

```text
watchman_1.2.3_checksums.txt
watchman_1.2.3_checksums.txt.bundle
watchman_1.2.3_build-info.txt
watchman_1.2.3_dependencies.txt
watchman_1.2.3_release-manifest.json
watchman_1.2.3_<os>_<arch>.tar.gz          (all Unix targets)
watchman_1.2.3_windows_amd64.zip
watchman_1.2.3_<os>_<arch>.cdx.json       (all five targets)
```

The archive for your platform is the one you install. The other platform
archives and SBOMs are still needed for full checksum and `verify-release.sh`
verification. If you download only one platform, remove the other lines from a
copy of the checksum file before using `shasum -c`. `verify-release.sh` requires
the full release directory.

## 2. Check integrity (all platforms)

```bash
sha256sum --ignore-missing -c watchman_1.2.3_checksums.txt
# macOS (download all release assets first; shasum has no --ignore-missing):
shasum -a 256 -c watchman_1.2.3_checksums.txt
```

A checksum proves the file matches the list. It does **not** prove who made the
list. The checksum list covers the platform archives, per-target SBOMs, release
manifest, dependency inventory, and build-info file.

The release manifest records the version, full source commit, build date, Go
toolchain, dirty-tree flag, and the SHA-256 of each archive, SBOM, and
dependency inventory. Compare those values with the downloaded files. A real
release must have `"dirty_tree": false`.

## 3. Verify signatures and provenance (strict)

Install `cosign` (v2.2 or newer) and the GitHub CLI (`gh`), then run:

```bash
./scripts/verify-release.sh \
  --dir ./dist \
  --version 1.2.3 \
  --repo Sourojitbanerjee/WatchmanAI \
  --commit <full-source-commit> \
  --strict
```

Strict mode fails closed when any of these is missing or invalid:

- checksum file, a listed artifact, or any missing/duplicate/unexpected
  checksum entry; unexpected files in the release directory are rejected;
- `dirty_tree` is not exactly `false` in both build-info and manifest;
- build-info fields, release manifest fields, source commit/tag binding, or
  dependency inventory hash;
- cosign bundle, or a signature that does not match the exact signer identity
  `https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/<tag>`
  and issuer `https://token.actions.githubusercontent.com`;
- GitHub attestation for any archive or SBOM, bound to the expected repository,
  `release.yml` signer workflow, `refs/tags/<tag>` source ref, full source
  digest, SLSA provenance v1 predicate, and denial of self-hosted runners;
- SBOM structure, version, or source revision.

Without `--strict`, the script checks checksums, build-info, release manifest,
dependency inventory, and SBOM structure. It does not verify signatures or
provenance. Local release-candidate validation in this repository ran without
`--strict` because `cosign` and `gh` were not installed; do not treat that as
signature or provenance verification.

## 4. Manual signature check

```bash
cosign verify-blob \
  --bundle watchman_1.2.3_checksums.txt.bundle \
  --certificate-identity \
    'https://github.com/Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml@refs/tags/v1.2.3' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  watchman_1.2.3_checksums.txt
```

Use the exact tag-bound identity. A regex or `refs/heads/...` identity is not
acceptable. Check the identity and issuer in the output.

## 5. Manual provenance check

```bash
gh attestation verify watchman_1.2.3_linux_amd64.tar.gz \
  --repo Sourojitbanerjee/WatchmanAI \
  --signer-workflow Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml \
  --source-ref refs/tags/v1.2.3 \
  --source-digest <full-source-commit> \
  --predicate-type https://slsa.dev/provenance/v1 \
  --deny-self-hosted-runners
```

Confirm the reported source commit and workflow match the release notes and
`watchman_1.2.3_build-info.txt`.

## 6. Inspect the manifest, dependency inventory, and SBOM

```bash
python3 -m json.tool watchman_1.2.3_release-manifest.json | less
cat watchman_1.2.3_dependencies.txt
python3 -m json.tool watchman_1.2.3_linux_amd64.cdx.json | less
# or with jq:
jq '.metadata.component, (.components | length)' watchman_1.2.3_linux_amd64.cdx.json
```

Confirm the version, `source_revision`, `go_toolchain`, and per-artifact hashes
in the manifest. Confirm the dependency inventory is non-empty and matches the
SBOM dependency set where expected. Per-target SBOMs list dependencies and
detected licenses; the inventory lists the Go module graph with versions and
module sums. These show dependencies; they do not certify them as safe.

## 7. Install and smoke test

```bash
tar -xzf watchman_1.2.3_linux_amd64.tar.gz
./watchman version
```

`version` must show the expected version, commit, build date, and Go toolchain.

## 8. Container images

The release workflow exports a multi-architecture OCI archive instead of
pushing to a registry. It creates the OCI archive, container SBOM, Buildx
container metadata JSON, and a digest file covering those files:

```bash
sha256sum -c watchman_1.2.3_container-digests.txt
# Container metadata contains the image/config digests reported by Buildx:
cat watchman_1.2.3_container-metadata.json
gh attestation verify watchman_1.2.3_container_multiarch.oci.tar \
  --repo Sourojitbanerjee/WatchmanAI \
  --signer-workflow Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml \
  --source-ref refs/tags/v1.2.3 \
  --source-digest <full-source-commit> \
  --predicate-type https://slsa.dev/provenance/v1 \
  --deny-self-hosted-runners
cosign verify-blob \
  --bundle watchman_1.2.3_container-digests.txt.bundle \
  --certificate-identity \
    'https://github.com/Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml@refs/tags/v1.2.3' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  watchman_1.2.3_container-digests.txt
```

Container metadata generation and verification were not run locally because no
Docker daemon or `cosign`/`gh` tools were available. Do not treat this section
as a locally verified result. Load the archive with `docker load` only after
verification. When registry publication is added, pull by digest and verify the
digest signature:

```bash
cosign verify \
  --certificate-identity \
    'https://github.com/Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml@refs/tags/v1.2.3' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/sourojitbanerjee/watchman@sha256:<digest>
```

(Registry publication is not enabled in this stage.)

## Failure handling

| Failure | Meaning | Action |
|---------|---------|--------|
| Checksum mismatch | File was modified or corrupted | Delete it; do not use |
| Missing, duplicate, or unexpected checksum entry | Release bundle is incomplete or has extra files | Do not use; re-download the full release |
| `dirty_tree` is not false | Release was built from an uncommitted tree | Do not use for a real release |
| Unexpected release artifact | File is not part of the expected release set | Do not use |
| cosign identity mismatch | Signed by a different workflow | Do not use; report it |
| Attestation not found | No provenance for this file | Treat as untrusted |
| SBOM revision mismatch | Wrong release bundle | Check the download |
| Manifest or dependency hash mismatch | Metadata does not match the files | Do not use; verify the download |
| Missing `gh`/`cosign` in strict mode | Cannot verify | Verification fails; install the tools |

## Trust limits

Verification proves integrity and origin for the build that produced the
artifact. It does not prove that the source is free of bugs, that dependencies
are safe, or that the release workflow itself is uncompromised. Report suspected
supply-chain issues through private vulnerability reporting.
