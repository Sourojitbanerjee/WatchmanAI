# Platform support

This page states which platforms Watchman ships binaries for, what is verified,
and what is not. Successful compilation is not proof that every runtime control
works on a platform.

## Supported operating systems and architectures

| Operating system | Architecture | Release artifact | Compile verification | Runtime verification status |
|---|---|---|---|---|
| macOS | arm64 | `watchman_<VERSION>_darwin_arm64.tar.gz` | Cross-build and CI compile | Binary version smoke tested locally; no macOS CI runner yet |
| macOS | amd64 | `watchman_<VERSION>_darwin_amd64.tar.gz` | Cross-build and CI compile | Compile only; no macOS runner runtime test |
| Linux | amd64 | `watchman_<VERSION>_linux_amd64.tar.gz` | CI and local cross-build | Primary CI test target, race tests, container smoke on Linux runner |
| Linux | arm64 | `watchman_<VERSION>_linux_arm64.tar.gz` | Cross-build and multi-architecture container build | Compile/build only; no native arm64 runtime test in CI |
| Windows | amd64 | `watchman_<VERSION>_windows_amd64.zip` | Cross-build and CI compile | Compile only; no Windows runner runtime test |

### Not distributed as release binaries

- macOS 32-bit, Windows arm64, Linux 32-bit, and other architectures are not
  release targets.
- `js/wasm` compiles in CI but cannot spawn subprocesses and is not a release
  artifact.
- Container images are built for Linux amd64 and Linux arm64 only. The release
  workflow exports an OCI archive; it does not push to a registry.

## Build requirements

- **Go toolchain:** `go1.26.12`, pinned in `go.mod` (`toolchain`), `Makefile`
  (`GO_TOOLCHAIN`), `Dockerfile` (`GO_IMAGE`), and CI/release workflows. The
  toolchain check script enforces exact patch agreement for release inputs.
- **Build mode:** `CGO_ENABLED=0`. Binaries are static Go builds with no C
  toolchain requirement.
- **Make targets:** `make build` builds the host binary; `make cross-build`
  builds all five supported targets under `build/cross/<os>_<arch>/`;
  `VERSION=<semver> make release-artifacts` invokes `scripts/release-build.sh`
  for archives, checksums, build metadata, and SBOMs; `make verify-repro` runs
  the cross-platform reproducibility check.
- **Release script tools on Unix-like hosts:** Bash, Python 3, `git`, and either
  `sha256sum` or `shasum`. SBOM generation with `SBOM=1` (default) downloads
  `cyclonedx-gomod@v1.12.0` through Go and needs module/tool access. Use
  `SBOM=0` only for local test builds.
- **Windows build hosts:** Go cross-compilation works with the standard Go
  toolchain. `scripts/release-build.sh`, `scripts/check-reproducibility.sh`, and
  the Makefile assume a Unix shell and standard Unix utilities; use a supported
  Unix build host or CI runner for release artifacts.
- **Release commit:** a clean git tree and full 40-character commit. Test builds
  may set `ALLOW_DIRTY=1`.

## Runtime requirements

- A static Watchman binary; no Go runtime installation, C library, or package
  manager is required on the target host.
- No root privilege is required for the Watchman process. Run it as a dedicated
  unprivileged user.
- Writable directories for evidence storage and the remote-delivery queue, with
  owner-only permissions on Unix (`0700` directories, `0600` files). Configuration
  and token files must not be group- or world-writable; token files must reject
  symlinks and unsafe permissions.
- Filesystem support for the configured evidence path and advisory file locks
  on Unix. On Windows, POSIX modes and `flock` are not enforced; use NTFS ACLs
  and do not share an evidence directory between processes.
- Network access to configured upstreams, DNS resolvers, remote evidence sinks,
  and telemetry endpoints. TLS verification uses the host trust store unless
  custom CA files are configured.
- For TLS interception, a locally trusted CA and writable certificate material.
- For shell-out or supervised subprocess features, the target OS process
  primitives listed below.

## Known platform limitations

### macOS (arm64 and amd64)

- Process supervision uses `Setpgid` and optional `/usr/bin/sandbox-exec`
  Seatbelt filesystem profiles. Seatbelt is not a network sandbox.
- macOS does not provide Linux `prlimit64`, Landlock, user namespaces, or
  seccomp. Strict sandbox mode fails closed if `/usr/bin/sandbox-exec` is
  unavailable; best-effort mode continues without it.
- Release binaries are not code-signed or notarized. Gatekeeper may block a
  downloaded binary until the operator allows it. Builds from source avoid the
  quarantine attribute.
- No macOS CI runtime job exists yet; arm64 local smoke testing does not prove
  amd64 runtime behavior.

### Linux (amd64 and arm64)

- Process supervision uses process groups, `PR_SET_PDEATHSIG`, and `prlimit64`.
  Landlock, seccomp, and user-namespace confinement are not applied by Watchman;
  use container or kernel isolation for untrusted children.
- Only Linux amd64 runs the full CI tests and container smoke test. Linux arm64
  is cross-built and included in the multi-architecture container build, but
  native arm64 runtime behavior is not yet tested in CI.
- Kernel features and container runtimes can differ across distributions.

### Windows (amd64)

- Process supervision uses Win32 Job Objects (`KILL_ON_JOB_CLOSE`, optional
  memory limit) and process groups.
- POSIX file modes and advisory locks are no-ops. Use NTFS ACLs and do not share
  one evidence directory between processes.
- No Windows CI runtime tests, Authenticode signing, installer, or package
  manager distribution exists yet.
- `scripts/release-build.sh` and the Makefile require a Unix-like shell; native
  Windows release artifact creation is not currently automated.

### Container and Kubernetes deployments

- Container images are Linux-only (amd64/arm64). The Stage 17 OCI archive was
  built for both platforms; runtime validation ran on Linux arm64 hosts
  (Docker Desktop and a kind arm64 node). Linux amd64 runtime was not exercised.
- Container images are not claimed to be bit-for-bit reproducible. Dockerfile
  base images are pinned by multi-architecture index digest, and the Kubernetes
  init container busybox is digest-pinned.
- Kubernetes manifests were live-tested in Stage 17 on a single-node kind
  cluster (Kubernetes v1.38.0, kindnet, local-path storage), including actual
  ingress/egress NetworkPolicy enforcement, probes, Secrets, PVC persistence,
  pod restart, and failure paths. Multi-node scheduling, other CNI plugins,
  IPv6 egress, real PV failure injection, and storage drivers other than
  local-path remain untested. See
  [phase17-deployment-validation-report.md](phase17-deployment-validation-report.md).

### General runtime boundary

- Watchman mediates only traffic routed through its listeners. A child process
  started by `watchman exec` or MCP stdio, or any unproxied process, can open
  sockets directly. Use OS network isolation when managing untrusted child
  processes.
- Opaque HTTPS through CONNECT is not content-inspected unless TLS interception
  is enabled.
- Pattern-based prompt-injection and DLP detection cannot guarantee detection of
  every novel payload.

For the full list, see [Known limitations](known-limitations.md) and
[Security model](security-model.md).
