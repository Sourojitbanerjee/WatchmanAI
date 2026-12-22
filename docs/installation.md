# Installation

This page explains how to get a Watchman binary and check that it runs.

## Requirements

- Go 1.26 or later. The Go module specifies Go `1.26.0`. CI uses Go `1.26.12`.
- Git, to clone the repository.
- A supported platform: macOS, Linux, or Windows. Some isolation features are
  platform-specific. See [Platform Support](platform-support.md) and
  [Known Limitations](known-limitations.md).

## Build from source

```bash
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git
cd WatchmanAI
go build -trimpath -o watchman ./cmd/watchman
```

You can also use the Makefile target:

```bash
make build
```

`make build` injects version metadata with linker flags.

## Check the binary

```bash
./watchman version
```

Observed output from a local build:

```text
watchman version 2a58137-dirty
  build date: 2026-12-21T09:51:17Z
  git commit: 2a58137d90b2dfb8bdc675cdffcb83f820f04f9e
  go version: go1.26.12
```

The commit and build date depend on your checkout and build command.

## Optional: put `watchman` on your PATH

```bash
install -m 0755 ./watchman /usr/local/bin/watchman
watchman version
```

If `go install` is available, you can also build into `GOBIN`:

```bash
go install ./cmd/watchman
```

## First checks

List the available presets:

```bash
./watchman presets
```

Generate and validate a configuration file:

```bash
./watchman generate config --preset balanced -o watchman.yaml
./watchman check --config watchman.yaml
```

Run the offline security test vectors:

```bash
./watchman test --config watchman.yaml --fail-on-gap
```

The balanced preset passes all 12 test vectors:

```text
Total: 12, Passed: 12, Failed: 0, Skipped: 0
```

For the next steps, see [Quick Start](quick-start.md).

## Container installation

The repository includes a `Dockerfile` and `compose.yaml`. The Docker build and
runtime were not executed in the environment where this documentation was
written because no Docker daemon was available. `docker compose config` was
validated. Use [Docker Deployment](deployment-docker.md) as an operator guide
and test the image in your environment.

## Verify checksums or artifacts

Release artifact verification is described in
[Artifact Verification](artifact-verification.md) and
[SBOM and Provenance](sbom-and-provenance.md).
