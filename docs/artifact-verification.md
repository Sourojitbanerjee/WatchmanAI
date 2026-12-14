# Artifact verification

This page shows how an independent user verifies a Watchman release. Do not run
an artifact whose verification fails.

## 1. Download

Download the archive for your platform, the checksum file, the checksum
signature bundle, and the SBOM from the release page.

```text
watchman_1.2.3_linux_amd64.tar.gz
watchman_1.2.3_linux_amd64.cdx.json
watchman_1.2.3_checksums.txt
watchman_1.2.3_checksums.txt.bundle
```

## 2. Check integrity (all platforms)

```bash
sha256sum --ignore-missing -c watchman_1.2.3_checksums.txt
# macOS:
shasum -a 256 -c watchman_1.2.3_checksums.txt
```

A checksum proves the file matches the list. It does **not** prove who made the
list.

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

- checksum file or a listed artifact;
- cosign bundle, or a signature that does not match the expected identity and
  issuer;
- GitHub attestation for any archive or SBOM;
- SBOM structure, version, or source revision.

Without `--strict`, only checksums and SBOM structure are checked and the tool
says so.

## 4. Manual signature check

```bash
cosign verify-blob \
  --bundle watchman_1.2.3_checksums.txt.bundle \
  --certificate-identity-regexp \
    '^https://github.com/Sourojitbanerjee/WatchmanAI/\.github/workflows/release\.yml@refs/tags/.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  watchman_1.2.3_checksums.txt
```

Check the identity and issuer in the output. A valid signature from another
workflow or repository is not acceptable.

## 5. Manual provenance check

```bash
gh attestation verify watchman_1.2.3_linux_amd64.tar.gz \
  --repo Sourojitbanerjee/WatchmanAI
```

Confirm the reported source commit and workflow match the release notes and
`watchman_1.2.3_build-info.txt`.

## 6. Inspect the SBOM

```bash
python3 -m json.tool watchman_1.2.3_linux_amd64.cdx.json | less
# or with jq:
jq '.metadata.component, (.components | length)' watchman_1.2.3_linux_amd64.cdx.json
```

Confirm the version, `watchman:source_revision`, and the dependency list. SBOM
contents show dependencies; they do not certify them as safe.

## 7. Install and smoke test

```bash
tar -xzf watchman_1.2.3_linux_amd64.tar.gz
./watchman version
```

`version` must show the expected version, commit, build date, and Go toolchain.

## 8. Container images

This stage exports a multi-architecture OCI archive instead of pushing to a
registry:

```bash
sha256sum watchman_1.2.3_container_multiarch.oci.tar
gh attestation verify watchman_1.2.3_container_multiarch.oci.tar \
  --repo Sourojitbanerjee/WatchmanAI
cosign verify-blob \
  --bundle watchman_1.2.3_container-digests.txt.bundle \
  --certificate-identity-regexp \
    '^https://github.com/Sourojitbanerjee/WatchmanAI/\.github/workflows/release\.yml@refs/tags/.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  watchman_1.2.3_container-digests.txt
```

Load the archive with `docker load` only after verification. When registry
publication is added, pull by digest and verify the digest signature:

```bash
cosign verify \
  --certificate-identity-regexp \
    '^https://github.com/Sourojitbanerjee/WatchmanAI/\.github/workflows/release\.yml@refs/tags/.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/sourojitbanerjee/watchman@sha256:<digest>
```

(Registry publication is not enabled in this stage.)

## Failure handling

| Failure | Meaning | Action |
|---------|---------|--------|
| Checksum mismatch | File was modified or corrupted | Delete it; do not use |
| Missing checksum entry | Artifact not part of this release | Do not use |
| cosign identity mismatch | Signed by a different workflow | Do not use; report it |
| Attestation not found | No provenance for this file | Treat as untrusted |
| SBOM revision mismatch | Wrong release bundle | Check the download |
| Missing `gh`/`cosign` in strict mode | Cannot verify | Verification fails; install the tools |

## Trust limits

Verification proves integrity and origin for the build that produced the
artifact. It does not prove that the source is free of bugs, that dependencies
are safe, or that the release workflow itself is uncompromised. Report suspected
supply-chain issues through private vulnerability reporting.
