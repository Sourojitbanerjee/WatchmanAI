# SBOM and provenance

An SBOM tells you which dependencies are in an artifact. Provenance tells you
which source revision and workflow produced it. Neither proves the code is safe.

## SBOM format

- Format: **CycloneDX 1.6 JSON**.
- Tool: `cyclonedx-gomod v1.12.0` (pinned), installed with `go install -trimpath` and run per release target.
- One SBOM per platform artifact, because Go build constraints change the module
  set: `watchman_<VERSION>_<os>_<arch>.cdx.json`.
- Contents: direct and transitive Go modules for that target, versions,
  package URLs, detected licenses (as evidence), the Watchman version, and two
  properties: `watchman:source_revision` and `watchman:build_version`.
- No timestamp and no serial number. With the tool installed using `-trimpath`, the tool binary hash recorded in `metadata.tools` is independent of local paths and module caches, so SBOMs are deterministic across independent clean environments. No provenance metadata is removed.

A container SBOM is generated from the exported OCI archive with
`syft v1.57.0` (pinned) during the release workflow.

## SBOM validation

The release workflow and `scripts/verify-release.sh` check:

- `bomFormat` is `CycloneDX` and `specVersion` is 1.5 or later;
- `metadata.component.version` equals the release version;
- `watchman:source_revision` equals the expected commit and
  `watchman:build_version` equals the release version;
- at least one dependency component exists;
- the document is valid JSON with no duplicate keys;
- every SBOM has exactly one checksum entry and a matching manifest hash.

This is a structural check. It is not a full CycloneDX schema validation and
does not prove completeness. Review components whose license is missing or
unexpected before publishing.

Stage 23 validation passed `make verify-repro` for all five platform SBOMs,
archives, manifest, dependency inventory, build-info, and checksums across two
independent clean environments, and passed the strict-verifier negative test
suite with fake `cosign`/`gh` shims. This was still local validation: no real
GitHub attestation or cosign signature was available locally.

## Provenance

Provenance is produced with **GitHub artifact attestations**
(`actions/attest-build-provenance v4.2.2`), which use Sigstore and short-lived
OIDC identities. No custom format is used.

Attested subjects:

- every `.tar.gz` and `.zip` release archive;
- every `.cdx.json` platform SBOM;
- the multi-architecture OCI archive, container SBOM, container metadata file, and container digest file.

The release build also writes a release manifest
(`watchman_<VERSION>_release-manifest.json`) and a dependency inventory
(`watchman_<VERSION>_dependencies.txt`). The manifest records the source commit,
build date, Go toolchain, dirty-tree flag, and actual SHA-256 hashes for every
archive, SBOM, and the dependency inventory. Both files are covered by the
signed checksum file.

The attestation records the repository, commit, workflow identity, workflow
invocation, and subject digest. Jenkins-style local builds have no attestation;
only artifacts built by the release workflow do.

## Verify provenance

```bash
gh attestation verify watchman_1.2.3_linux_amd64.tar.gz \
  --repo Sourojitbanerjee/WatchmanAI \
  --signer-workflow Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml \
  --source-ref refs/tags/v1.2.3 \
  --source-digest <full-source-commit> \
  --predicate-type https://slsa.dev/provenance/v1 \
  --deny-self-hosted-runners
```

`gh` prints the signing workflow, source repository, commit, and subject digest.
Use `--format json` for machine checks. Verification fails if the file digest
does not match the attestation or if the signer workflow, tag, commit, or
predicate is wrong.

## Verify the signature

```bash
cosign verify-blob \
  --bundle watchman_1.2.3_checksums.txt.bundle \
  --certificate-identity \
    'https://github.com/Sourojitbanerjee/WatchmanAI/.github/workflows/release.yml@refs/tags/v1.2.3' \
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
- `watchman_<VERSION>_container-metadata.json` (Buildx metadata);
- `watchman_<VERSION>_container-digests.txt` (SHA-256 of archive, SBOM, and metadata).

The workflow attests the archive, SBOM, metadata, and digest file, and signs the
digest file with keyless cosign. No registry push happens in this stage, so
there is no published registry manifest digest yet. When publication is added,
the manifest digest must be signed and pinned by digest, not by tag.

Local Stage 17 validation built the same `linux/amd64` + `linux/arm64` OCI
archive with Buildx, generated a CycloneDX container SBOM with `syft v1.57.0`,
recorded Buildx metadata and the platform manifests/config digests, and wrote
the Go module dependency inventory. The SBOM was checked as valid JSON with
CycloneDX 1.6 structure and dependency components. No registry push, cosign
signature, or GitHub attestation was produced locally because those tools and
identities are unavailable outside the GitHub workflow; the local artifacts
must not be described as signed or attested. See
[phase17-deployment-validation-report.md](phase17-deployment-validation-report.md).

## Limitations

- The release workflow has not been executed from GitHub-hosted runners here.
  Provenance and keyless signature verification are therefore documented, not
  runtime-tested.
- The container image, OCI archive, SBOM, and digest metadata were validated
  locally in Stage 17. Release-workflow OCI SBOM generation on GitHub-hosted
  runners, provenance attestations, and keyless signatures have not been run.
- SBOM license detection can be wrong or incomplete. Treat it as a starting
  point, not a legal review. The container SBOM is a structural validation, not
  a full CycloneDX schema validation, vulnerability scan, or license audit.
