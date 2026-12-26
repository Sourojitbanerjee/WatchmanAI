# Reproducible builds

Watchman complete release artifact sets are reproducible: two clean builds of the
same source, flags, toolchain, version, commit, and build epoch produce
byte-identical archives, binaries, SBOMs, release manifest, dependency
inventory, build-info, and checksums. Container images are not claimed to be
reproducible; see the end of this page.

## Build inputs

| Input | Source | Why it matters |
|-------|--------|----------------|
| Go toolchain | `go.mod` `toolchain`, `Makefile` `GO_TOOLCHAIN`, `Dockerfile` `GO_IMAGE` (`1.26.12`), enforced by `scripts/release-build.sh`, `scripts/check-reproducibility.sh`, and `make check-toolchain` | Different toolchains emit different code |
| Module content | `go.mod`, `go.sum` | `go.sum` pins module hashes |
| Compiler flags | `-trimpath -buildvcs=false -ldflags "-s -w -X …"` | Removes machine paths and VCS-derived metadata |
| SBOM tool | `cyclonedx-gomod@v1.12.0` installed with `go install -trimpath` | Removes local paths from the tool binary hash embedded in SBOM `metadata.tools` |
| Version | `VERSION` | Injected by ldflags |
| Commit | `RELEASE_COMMIT` | Injected by ldflags; replaces VCS stamping |
| Build date | `SOURCE_DATE_EPOCH`, else the commit timestamp | Fixed build metadata |
| Environment | `CGO_ENABLED=0`, empty `GOFLAGS` | No C toolchain, no ambient flags |

`-buildvcs=false` is required. Go's default VCS stamping embeds commit time and
dirty state, which differ between checkouts. The commit is injected explicitly
instead, so `watchman version` still reports it.

`-s -w` strips the symbol table and DWARF data. This reduces artifact size and
is the current project convention. Debuggers lose source-level symbol
information; build the binary without those flags when debugging:

```bash
go build -trimpath -buildvcs=false -o watchman-debug ./cmd/watchman
```

## Verify complete release reproducibility

```bash
make verify-repro
```

`scripts/check-reproducibility.sh` copies the current source into two independent
clean trees, gives each tree identical deterministic clean git metadata for
`cyclonedx-gomod`, and runs `scripts/release-build.sh` in each environment with
separate `GOCACHE`, `GOMODCACHE`, `GOPATH`, and `HOME` directories. It compares
the complete output file set and SHA-256 hashes of all 14 release outputs:

- five platform archives (`.tar.gz` / `.zip`);
- five per-target CycloneDX SBOMs;
- release manifest, dependency inventory, build-info, and checksums.

Any missing, extra, or differing artifact fails the check. CI runs this test in
the `Validate` job and the release workflow runs it in `source`.

## SBOM tool self-hash provenance

Earlier builds installed `cyclonedx-gomod` without `-trimpath`. The tool binary
hash recorded in each SBOM's `metadata.tools` then depended on local build paths
and module-cache locations, so SBOM bytes differed across independent clean
environments. Installing the pinned tool with `go install -trimpath` makes the
tool binary and therefore its recorded hash identical across clean module caches.
The useful `metadata.tools` hash remains present; no provenance field was
removed or normalized away. Tool binary reproducibility was checked with two
separate `GOMODCACHE`/`GOCACHE`/`GOPATH` installs (identical SHA-256:
`82346c929771e01ea19dcfaf97a146c6932611b6ae81059a28dd728f67ee3a2e`), and the
full artifact set now matches byte-for-byte in `make verify-repro`.

## Cross-platform note

The reproducibility script compares all five supported targets locally. The
release script uses the same flags for every target. Comparing artifacts across
different OSes is meaningless; compare builds of the same target on different
machines. A third-party verifier should rebuild with the recorded `VERSION`,
`RELEASE_COMMIT`, `SOURCE_DATE_EPOCH`, and pinned Go toolchain from
`watchman_<VERSION>_build-info.txt`.

Archives are deterministic: GNU tar is not used; a Python packer fixes entry
order, owner/group, mode, and mtime; gzip uses `mtime` from
`SOURCE_DATE_EPOCH` with no filename. ZIP entries use a fixed 1980 timestamp.

## Container images

Container images are **not** claimed reproducible:

- Base image tags can move; digest pinning is recommended but not enforced.
- BuildKit metadata, layer timestamps, and the builder version affect the image
  manifest and config.
- The release workflow exports a multi-architecture OCI archive and records its
  SHA-256, but does not claim bit-for-bit rebuild equality.

The image is traceable: OCI labels record version, revision, source, and build
date, and provenance attestations bind the exported archive to the workflow and
commit. Digest pinning for published images belongs to the registry-publication
stage.
