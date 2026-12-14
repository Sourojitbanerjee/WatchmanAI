# Reproducible builds

Watchman release **binaries** are reproducible: two clean builds of the same
tree, flags, toolchain, version, and commit produce byte-identical files.
Container images are not claimed to be reproducible; see the end of this page.

## Build inputs

| Input | Source | Why it matters |
|-------|--------|----------------|
| Go toolchain | `Dockerfile` `GO_IMAGE` (`1.26.12`), enforced by `scripts/release-build.sh` and `make check-toolchain` | Different toolchains emit different code |
| Module content | `go.mod`, `go.sum` | `go.sum` pins module hashes |
| Compiler flags | `-trimpath -buildvcs=false -ldflags "-s -w -X …"` | Removes machine paths and VCS-derived metadata |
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

## Verify locally

```bash
make verify-repro
```

This builds `linux/amd64` twice, in two temporary source trees with separate
`GOCACHE` directories, and compares SHA-256 hashes. It fails on any difference.

For the full artifact set (archives, SBOMs, checksums):

```bash
rm -rf /tmp/rel-a /tmp/rel-b
VERSION=0.0.0-test ALLOW_DIRTY=1 DIST_DIR=/tmp/rel-a ./scripts/release-build.sh
VERSION=0.0.0-test ALLOW_DIRTY=1 DIST_DIR=/tmp/rel-b ./scripts/release-build.sh
diff /tmp/rel-a/watchman_0.0.0-test_checksums.txt \
     /tmp/rel-b/watchman_0.0.0-test_checksums.txt
```

## Results recorded in this stage

Environment: macOS arm64, Go 1.26.12 (downloaded via `GOTOOLCHAIN`), same tree.

- Binary reproducibility (`make verify-repro`, linux/amd64): both builds produced
  `eda0c0aa04ef72f00eafd63df3c68afb63e5f9fb7b4ecd03bda31cedecaf4502`
  (the hash changes when the source tree changes; equality between the two
  builds is the property being tested).
- Full artifact set: two builds with the same `VERSION`, `RELEASE_COMMIT`, and
  commit timestamp produced identical `checksums.txt` contents, so every
  archive, binary, and SBOM matched.
- Archives are deterministic: GNU tar is not used; a Python packer fixes entry
  order, owner/group, mode, and mtime; gzip uses `mtime` from
  `SOURCE_DATE_EPOCH` with no filename. ZIP entries use a fixed 1980 timestamp.

## Cross-platform note

Reproducibility was checked for `linux/amd64` locally. The release script uses
the same flags for all five targets. Comparing artifacts across different OSes
is meaningless; compare builds of the same target on different machines. A
third-party verifier should rebuild with the recorded `VERSION`,
`RELEASE_COMMIT`, and `SOURCE_DATE_EPOCH` from `watchman_<VERSION>_build-info.txt`.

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
