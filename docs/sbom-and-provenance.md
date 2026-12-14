# SBOM and provenance

An SBOM tells you which dependencies are in an artifact. Provenance tells you
which source revision and workflow produced it. Neither proves the code is safe.

## SBOM format

- Format: **CycloneDX 1.6 JSON**.
- Tool: `cyclonedx-gomod v1.12.0` (pinned), run per release target.
- One SBOM per platform artifact, because Go build constraints change the module
  set: `watchman_<VERSION>_<os>_<arch>.cdx.json`.
- Contents: direct and transitive Go modules for that target, versions,
  package URLs, detected licenses (as evidence), the Watchman version, and two
  properties: `watchman:source_revision` and `watchman:build_version`.
- No timestamp and no serial number, so SBOMs are deterministic.

A container SBOM is generated from the exported OCI archive with
`syft v1.57.0` (pinned) during the release workflow.

## SBOM validation

The release workflow and `scripts/verify-release.sh` check:

- `bomFormat` is `CycloneDX` and `specVersion` is 1.5 or later;
- `metadata.component.version` equals the release version;
- `watchman:source_revision` equals the expected commit when supplied;
- at least one dependency component exists;
- the document is valid JSON.

This is a structural check. It is not a full CycloneDX schema validation and
does not prove completeness. Review components whose license is missing or
unexpected before publishing.

Local validation in this stage passed for all five platform SBOMs (structural
checks, version and revision match).

## Provenance

Provenance is produced with **GitHub artifact attestations**
(`actions/attest-build-provenance v4.2.2`), which use Sigstore and short-lived
OIDC identities. No custom format is used.

Attested subjects:

- every `.tar.gz` and `.zip` release archive;
- every `.cdx.json` platform SBOM;
- the multi-architecture OCI archive, container SBOM, and container digest file.

The attestation records the repository, commit, workflow identity, workflow
invocation, and subject digest. Jenkins-style local builds have no attestation;
only artifacts built by the release workflow do.

## Verify provenance

```bash
gh attestation verify watchman_1.2.3_linux_amd64.tar.gz \
  --repo Sourojitbanerjee/WatchmanAI
```

`gh` prints the signing workflow, source repository, commit, and subject digest.
Use `--format json` for machine checks. Verification fails if the file digest
does not match the attestation.

## Verify the signature

```bash
cosign verify-blob \
  --bundle watchman_1.2.3_checksums.txt.bundle \
  --certificate-identity-regexp \
    '^https://github.com/Sourojitbanerjee/WatchmanAI/\.github/workflows/release\.yml@refs/tags/.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  watchman_1.2.3_checksums.txt
```

The checksum file covers every artifact, so a valid signature over it protects
the whole set. Verify the identity and issuer; a valid signature from a
different workflow proves nothing about this repository's release process.

## Trust model

| Claim | Evidence |
|-------|----------|
| Artifact was not modified after download | SHA-256 checksum |
| Checksum file came from the Watchman release workflow | Keyless cosign signature over the checksum file |
| Archive was built by this repository, commit, and workflow | GitHub artifact attestation |
| Dependencies are listed | SBOM |
| Dependencies are safe | **Not proven** by any of the above |
| Source code is correct | **Not proven** by signing or provenance |

Keyless verification assumes GitHub's OIDC issuer and Sigstore public
infrastructure are available and trusted. Air-gapped verification needs a
mirrored trust root and is out of scope.

## Container image

The release workflow builds `linux/amd64` and `linux/arm64` as one OCI archive
and records:

- `watchman_<VERSION>_container_multiarch.oci.tar` (image content);
- `watchman_<VERSION>_container.cdx.json` (SBOM);
- `watchman_<VERSION>_container-digests.txt` (SHA-256 of the archive).

The archive and digest file carry provenance attestations and a keyless cosign
signature over the digest file. No registry push happens in this stage, so there
is no registry manifest digest yet. When publication is added, the manifest
digest must be signed and pinned by digest, not by tag.

## Limitations

- The release workflow has not been executed from GitHub-hosted runners here.
  Provenance and keyless signature verification are therefore documented, not
  runtime-tested.
- The container image was not built locally (no Docker daemon), so its SBOM and
  digest are not validated in this environment.
- SBOM license detection can be wrong or incomplete. Treat it as a starting
  point, not a legal review.
