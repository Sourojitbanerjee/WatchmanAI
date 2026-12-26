# Platform support

This page states which platforms Watchman ships binaries for, what is verified,
and what is not. Successful compilation is not proof that every runtime control
works on a platform.

## Supported operating systems and architectures

| Operating system | Architecture | Release artifact | Compile verification | Runtime verification status |
|---|---|---|---|---|
| macOS | arm64 | `watchman_<VERSION>_darwin_arm64.tar.gz` | Cross-build and CI compile | Stage 19 full local runtime checks passed on macOS 27.3 arm64; no macOS CI runner yet |
| macOS | amd64 | `watchman_<VERSION>_darwin_amd64.tar.gz` | Cross-build and CI compile | Compile only; no amd64 runtime test (no Rosetta or Intel host in Stage 19) |
| Linux | amd64 | `watchman_<VERSION>_linux_amd64.tar.gz` | CI and local cross-build | CI workflow runs tests, race tests, and container smoke on Ubuntu amd64; Stage 19 local runtime checks passed only under QEMU user-mode emulation, not native amd64 |
| Linux | arm64 | `watchman_<VERSION>_linux_arm64.tar.gz` | Cross-build and multi-architecture container build | Stage 19 full local runtime checks passed on an Ubuntu 25.10 arm64 VM; no native arm64 runtime job in CI |
| Windows | amd64 | `watchman_<VERSION>_windows_amd64.zip` | Cross-build and CI compile; Windows test binaries compile | Compile only; no Windows runtime execution (Stage 19 did not run on Windows) |

Stage 19 evidence, commands, and remaining gaps are recorded in
[phase19-platform-validation-report.md](phase19-platform-validation-report.md).

### Not distributed as release binaries

- macOS 32-bit, Windows arm64, Linux 32-bit, and other architectures are not
  release targets.
- `js/wasm` compiles in CI but cannot spawn subprocesses and is not a release
  artifact.
- Container images are built for Linux amd64 and Linux arm64 only. The release
  workflow exports an OCI archive; it does not push to a registry. Stage 19
  validated the Linux release binaries, not container images or Kubernetes
  manifests; those runtime claims remain based on Stage 17.

## Build requirements

- **Go toolchain:** `go1.26.12`, pinned in `go.mod` (`toolchain`), `Makefile`
  (`GO_TOOLCHAIN`), `Dockerfile` (`GO_IMAGE`), and CI/release workflows. The
  toolchain check script enforces exact patch agreement for release inputs.
- **Build mode:** `CGO_ENABLED=0`. Linux and Windows binaries are static Go
  builds. macOS binaries link only Apple system libraries (libSystem,
  CoreFoundation, Security, libresolv); no C toolchain or third-party C library
  is required.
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

- A Watchman binary; no Go runtime installation or package manager is required
  on the target host. Linux and Windows binaries are static; macOS binaries use
  only Apple system libraries.
- No root privilege is required for the Watchman process. Run it as a dedicated
  unprivileged user.
- Writable directories for evidence storage and the remote-delivery queue, with
  owner-only permissions on Unix (`0700` directories, `0600` files). Configuration
  and token files must not be group- or world-writable; token files must reject
  symlinks and unsafe permissions.
- Filesystem support for the configured evidence path and advisory file locks
  on Unix. The recorder holds a lifetime-exclusive non-blocking OS writer lock
  from `Open` to `Close` and rejects a second live writer with
  `ErrWriterActive`. On Windows, POSIX permission/ownership checks are not
  enforced and the lifetime `LockFileEx` path is not runtime-validated. Use NTFS
  ACLs and do not share an evidence directory between processes. Non-Unix
  platforms without advisory file locking rely on the in-process owner registry
  only.
- Network access to configured upstreams, DNS resolvers, remote evidence sinks,
  and telemetry endpoints. TLS verification uses the host trust store unless
  custom CA files are configured.
- For TLS interception, a locally trusted CA and writable certificate material.
- For shell-out or supervised subprocess features, the target OS process
  primitives listed below.

## Known platform limitations

### macOS (arm64 and amd64)

- Process supervision uses `Setpgid` and optional `/usr/bin/sandbox-exec`
  Seatbelt profiles for filesystem restrictions and for the all-or-nothing
  `sandbox.network_mode=deny` child network block. Seatbelt is not a per-rule
  network policy engine.
- macOS does not provide Linux `prlimit64`, Landlock, user namespaces, or
  seccomp. Strict sandbox mode fails closed if `/usr/bin/sandbox-exec` is
  unavailable; best-effort mode continues without it.
- Release binaries are not code-signed or notarized. Gatekeeper may block a
  downloaded binary until the operator allows it. Builds from source avoid the
  quarantine attribute.
- No macOS CI runtime job exists yet. Stage 19 ran the full local runtime
  harness on macOS 27.3 arm64; macOS amd64 has only been compiled, so arm64
  results do not prove amd64 runtime behavior.

### Linux (amd64 and arm64)

- Process supervision uses process groups, `PR_SET_PDEATHSIG`, and a self-exec
  pre-exec helper that applies `setrlimit` limits before `execve` of the target.
  A handshake pipe confirms limits were applied before the child target runs;
  helper failure fails closed. Landlock, seccomp, and user-namespace confinement
  are not applied by Watchman; use container or kernel isolation for untrusted
  children.
- Only Linux amd64 runs the full CI tests and container smoke test in the
  workflow configuration. Linux arm64 passed Stage 19 local runtime checks on
  Ubuntu 25.10 arm64 (Lima VM), but native arm64 runtime behavior is still not
  tested in CI. Stage 19 Linux amd64 runtime checks ran under QEMU user-mode
  emulation on arm64, not on native amd64 hardware; the `ubuntu-24.04` CI job is
  the intended native amd64 test path.
- Kernel features and container runtimes can differ across distributions.

### Windows (amd64)

- Process supervision uses Win32 Job Objects (`KILL_ON_JOB_CLOSE`, optional
  memory limit) and process groups. Children are launched suspended
  (`CREATE_SUSPENDED`), assigned to the configured Job Object, and resumed with
  `ntdll!NtResumeProcess`, closing the post-start Job assignment race. Graceful
  stop sends `CTRL_BREAK_EVENT` to the child process group via
  `GenerateConsoleCtrlEvent`; when no console is attached, forced Job Object
  termination runs after the grace timeout. Windows source and test binaries
  compile, but this behavior has no Windows runtime test yet.
- POSIX file modes and ownership checks are no-ops. The recorder has a Windows
  lifetime non-blocking `LockFileEx` writer lock in source, but locking behavior
  is not runtime-tested. Use NTFS ACLs and do not share one evidence directory
  between processes.
- No Windows CI runtime tests, Authenticode signing, installer, Windows service
  manager, or package manager distribution exists yet. The CLI runs in the
  foreground; Windows shutdown handles `os.Interrupt` only and has no `SIGUSR1`
  kill-switch toggle.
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
