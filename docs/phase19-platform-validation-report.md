# Stage 19: Cross-Platform Runtime and Compatibility Validation Report

## 1. Scope and result labels

Stage 19 validates the platforms claimed in
[platform-support.md](platform-support.md) and compares verified behavior with
[README.md](../README.md).

Result labels used in this report:

- **Executed (native)**: the target binary ran on that OS and CPU architecture.
- **Executed (emulated)**: the target binary ran under instruction emulation,
  not on native hardware of that architecture.
- **Compiled only**: the binary and selected test binaries compiled, but no
  runtime check executed on that platform. Compilation is not runtime support.

No production code or platform security control was changed in Stage 19. This
work changed documentation only; it did not weaken any platform-specific
protection.

## 2. Environment

| Item | Value |
|---|---|
| Source revision | `0bd24d1827aee0be5fccc64da41748df40ab0420` (clean before report edits) |
| Host | macOS 27.3 (build `26C62`), Darwin `27.3.0`, Apple M2, `arm64` |
| Go toolchain | `go1.26.12 darwin/arm64` (`go.mod` and toolchain pins agree) |
| Host tool availability | Go 1.26.12, Python 3, Lima 2.0.2, QEMU 10.1.2, Vagrant 2.4.9; Docker Desktop daemon not running; Rosetta not installed; no Wine; no Windows VM |
| macOS arm64 runtime | Native host process |
| Linux arm64 runtime | Ubuntu 25.10 (Questing), kernel `6.17.0-6-generic aarch64`, Lima 2.0.2 VM (`default`) |
| Linux amd64 runtime | Same Ubuntu arm64 VM, linux/amd64 binary run under static `qemu-x86_64` version 10.1.0 (`1:10.1.0+ds-5ubuntu2.7`) |
| macOS amd64 runtime | None (`arch -x86_64 /usr/bin/true` failed with `Bad CPU type in executable`) |
| Windows amd64 runtime | None (compiled only; no Windows host, VM, or Wine) |
| js/wasm runtime | None (compiled only; not a release artifact) |
| CI runners | Not executed locally; workflows were inspected (CI jobs use `ubuntu-24.04`) |

Test network conditions were localhost only: a local Python HTTP origin on
`127.0.0.1`, Watchman fetch proxy on loopback, and no external network endpoints
for runtime checks.

## 3. Part A: Build validation

### Commands

```bash
cd /path/to/WatchmanAI  # repository root

# Dependency resolution and tidiness
go mod download
go mod verify
go mod tidy -diff
go list -m all | wc -l

# Compile every package for each supported target
for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do
  os=${t%/*}; ar=${t#*/}
  env CGO_ENABLED=0 GOOS=$os GOARCH=$ar GOFLAGS= go build ./...
done

# js/wasm compile-only scope
env CGO_ENABLED=0 GOOS=js GOARCH=wasm GOFLAGS= go build ./...
env CGO_ENABLED=0 GOOS=js GOARCH=wasm GOFLAGS= go build -trimpath \
  -o /tmp/phase19/bin/watchman.wasm ./cmd/watchman

# Five release targets with embedded metadata
make cross-build CROSS_BUILD_DIR=/tmp/phase19/cross \
  VERSION=19.0.0-test \
  GIT_COMMIT=0123456789abcdef0123456789abcdef01234567 \
  BUILD_DATE=2026-12-26T00:00:00Z

# Reproducibility check (two clean trees, separate caches, same flags)
./scripts/check-reproducibility.sh

# Full release artifact build and checksum/manifest/SBOM verification
VERSION=19.0.0-test DIST_DIR=/tmp/phase19/dist ALLOW_DIRTY=1 SBOM=1 \
  ./scripts/release-build.sh
VERSION=19.0.0-test ./scripts/verify-release.sh \
  --dir /tmp/phase19/dist --version 19.0.0-test \
  --repo Sourojitbanerjee/WatchmanAI \
  --commit 0bd24d1827aee0be5fccc64da41748df40ab0420

# Compile Windows tests without running them
for pkg in ./internal/process ./internal/securefile ./internal/flightrecorder \
  ./internal/config ./internal/secperm ./internal/cli/runtime ./internal/cliutil \
  ./internal/enforce ./cmd/watchman; do
  env GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOFLAGS= \
    go test -c -o "/tmp/phase19/bin/win_tests/$(echo $pkg | tr '/.' '__').test.exe" "$pkg"
done
```

### Results

| Check | Result |
|---|---|
| `go mod download` | Passed |
| `go mod verify` | Passed (`all modules verified`) |
| `go mod tidy -diff` | Passed (no diff) |
| Module count (`go list -m all`) | 19 lines |
| `go build ./...` for all five targets | Passed for each target |
| `GOOS=js GOARCH=wasm go build ./...` and CLI build | Passed; produced 22 MiB `watchman.wasm` |
| `make cross-build` | Passed for all five targets |
| Cgo usage | No `import "C"` found in Go sources; all binaries report `CGO_ENABLED=0` |
| `go version -m` build settings | `-buildmode=exe -compiler=gc -trimpath=true CGO_ENABLED=0`; GOARCH/GOOS match target; `GOAMD64=v1`, `GOARM64=v8.0` |
| Embedded version metadata (host + Linux) | `watchman version 19.0.0-test`, build date `2026-12-26T00:00:00Z`, git commit `0123456789abcdef0123456789abcdef01234567`, go1.26.12 |
| `release-build.sh` with SBOM | Passed; 5 archives, 5 CycloneDX SBOMs, checksums, build-info, dependency inventory, manifest |
| `verify-release.sh` (non-strict) | Passed: `OK (checksums, manifest, dependencies, SBOM; authenticity not checked without --strict)` |
| Windows test compile | All selected packages with tests compiled (8 test binaries); `internal/secperm` has no test files |

### Binary metadata and static linking observations

| Target | Artifact type | Size | Dynamic-link observations |
|---|---|---:|---|
| darwin/arm64 | Mach-O 64-bit arm64 executable | 11,616,610 B | `otool -L`: Apple system libraries only (`libSystem`, `libresolv`, `CoreFoundation`, `Security`); no third-party or Cgo library; `CGO_ENABLED=0` |
| darwin/amd64 | Mach-O 64-bit x86_64 executable | 12,665,584 B | Same Go build settings; not executed |
| linux/arm64 | ELF 64-bit aarch64 executable, statically linked, stripped | 11,337,890 B | Static ELF; no interpreter observed by `file` |
| linux/amd64 | ELF 64-bit x86-64 executable, statically linked, stripped | 12,419,234 B | Static ELF; no interpreter observed by `file` |
| windows/amd64 | PE32+ console x86-64 executable | 12,791,808 B | Go console executable; `CGO_ENABLED=0`; not executed |

The wording "static binary" is exact for Linux and Windows, but macOS Mach-O
binaries still link Apple system libraries. No Go runtime installation, C
toolchain, or third-party C library is required on any target.

### Reproducibility

`./scripts/check-reproducibility.sh` built each of the five targets twice in
separate clean trees with separate caches and fixed flags. All five pairs matched:

| Target | SHA-256 (A and B identical) |
|---|---|
| darwin/arm64 | `d7949e60c72533e02a030029b5d8d3a88308d049617669d30d1265308b802301` |
| darwin/amd64 | `12f686f485b2a4f40ec7625d36bd91f781174fb9d4294ee957523438550898fa` |
| linux/amd64 | `8a6dd01fa21a3a5b05828428489796574250c72af044746fc74e60c739d15a9b` |
| linux/arm64 | `d6a77411b5bcc81fc9d9a52ba4785cdf9e23875dfcb39fa1272f30f4462db076` |
| windows/amd64 | `e2cdcdf4191c5463ee3006ddd6130e552252a192816a5404cf2663f3b339700f` |

### Build tag selection

`go list` confirmed the intended platform-specific files are selected:

| Package | darwin/arm64 and darwin/amd64 | linux/amd64 and linux/arm64 | windows/amd64 | js/wasm |
|---|---|---|---|---|
| `internal/process` | `supervisor_darwin.go`, `supervisor_unix.go` | `supervisor_linux.go`, `supervisor_unix.go` | `supervisor_windows.go` | `supervisor_wasm.go` |
| `internal/flightrecorder` | `lock_unix.go`, `open_unix.go` | `lock_unix.go`, `open_unix.go` | `lock_windows.go`, `open_other.go` | `lock_other.go`, `open_other.go` |
| `internal/securefile` | `open_unix.go` | `open_unix.go` | `open_windows.go` | `open_other.go` |

| `internal/secperm` | `secperm_unix.go` | `secperm_unix.go` | `secperm_windows.go` | `secperm_unix.go` |
| `internal/cli/runtime` | `signal_unix.go` | `signal_unix.go` | `signal_other.go` | `signal_other.go` |
| `internal/config` | `file_security_unix.go` | `file_security_unix.go` | `file_security_other.go` | `file_security_other.go` |

Notes:

- `internal/securefile` uses `open_windows.go` (`os.OpenRoot`) on Windows and `open_other.go` on js/wasm.
- `internal/process` uses `supervisor_wasm.go` for `js || wasip1`; it returns
  `ErrUnsupported` for subprocess preparation, limits, signals, and tree kill.
- `internal/process/supervisor_other_unix.go` exists for other Unix targets but
  is not part of any release target.

## 4. Part B: Runtime validation

### Harness and commands

The same Python standard-library harness was used for every executed target:
`/tmp/phase19/scripts/platform_runtime.py`. All `/tmp/phase19` paths were
temporary local paths and were removed after validation; substitute new
temporary directories when you rerun these commands. The harness checks CLI
startup, configuration load and rejection cases, filesystem operations and
permissions, proxy startup,
network enforcement, DNS resolution to loopback, file descriptor stability,
two-process shared evidence locking, SIGUSR1/SIGTERM/SIGINT behavior, offline
evidence verification, supervised child execution, timeout tree termination,
and platform sandbox behavior.

Representative commands:

```bash
# macOS arm64 native
python3 /tmp/phase19/scripts/platform_runtime.py \
  --watchman /tmp/phase19/bin/watchman_darwin_arm64 \
  --label darwin-arm64 --expect-os darwin --expect-arch arm64 \
  --out /tmp/phase19/results/darwin_arm64.json \
  --workdir /tmp/phase19/work/darwin_arm64

# Linux arm64 native (inside Lima Ubuntu 25.10 arm64 VM)
limactl shell default -- python3 /tmp/phase19/scripts/platform_runtime.py \
  --watchman /tmp/phase19/bin/watchman_linux_arm64 \
  --label linux-arm64 --expect-os linux --expect-arch arm64 \
  --out /tmp/phase19/results/linux_arm64.json \
  --workdir /tmp/phase19/work/linux_arm64

# Linux amd64 under QEMU user-mode emulation (not native amd64)
limactl shell default -- python3 /tmp/phase19/scripts/platform_runtime.py \
  --watchman /tmp/phase19/bin/watchman_linux_amd64 \
  --launcher /tmp/qemu-user/usr/bin/qemu-x86_64 --emulated \
  --label linux-amd64-qemu-user --expect-os linux --expect-arch amd64 \
  --out /tmp/phase19/results/linux_amd64_qemu.json \
  --workdir /tmp/phase19/work/linux_amd64_qemu
```

Binaries and the harness were copied to the VM with a tar stream over
`limactl shell`; guest work ran under `/tmp/phase19`. QEMU user-mode was
obtained without root by extracting the Ubuntu `qemu-user` package into
`/tmp/qemu-user` inside the VM.

### Results matrix

| Target | Execution kind | Result | Notes |
|---|---|---|---|
| macOS arm64 | Executed (native) | 26/26 checks passed | macOS 27.3, Apple M2; Seatbelt available |
| Linux arm64 | Executed (native VM) | 26/26 checks passed | Ubuntu 25.10, kernel 6.17.0-6-generic, Lima VM |
| Linux amd64 | Executed (emulated) | 26/26 checks passed | QEMU user-mode 10.1.0 on the arm64 VM; not native amd64 |
| macOS amd64 | Compiled only | Not executed | No Rosetta or Intel host |
| Windows amd64 | Compiled only | Not executed | No Windows runtime available |
| js/wasm | Compiled only | Not applicable to runtime harness | Subprocess supervisor returns `ErrUnsupported`; not a release artifact |

### Checks passed on all three executed targets

| Area | Observed result |
|---|---|
| CLI startup | `watchman version` exit 0 with injected metadata; `--help` lists commands |
| Host capability probe | `watchman sandbox probe --json` reports matching OS/arch; macOS reports Seatbelt; Linux reports pgroup/PDEATHSIG/prlimit64 and network namespace requirement |
| Configuration load | `watchman check --config` returns valid JSON and valid policy hash |
| Config safety | Group-writable config (`0664`) rejected; symlinked config rejected |
| Filesystem operations | Key generation creates mode-0600 key and `.pub`; evidence directory created `0700`; evidence files and lock file `0600` |
| Evidence symlink rejection | Symlinked evidence directory fails startup with `unsafe evidence path or permissions ... must not be a symlink` |
| Proxy startup | `watchman proxy listening on 127.0.0.1:<port>`; listener alive |
| Allowed network operation | Fetch of local origin through proxy returned 200 with origin content |
| SSRF network restriction | Fetch of `http://169.254.169.254/latest/meta-data/` returned 403 with `ssrf_metadata` |
| DNS behavior | Fetch of `http://localhost:<port>/hello` resolved and returned 200; IP allowlist allows loopback |
| File descriptor management | 40 sequential proxy requests all returned 200; FD count stayed stable (macOS 14→14, Linux 8→8 on arm64 and amd64/QEMU) |
| File locking / shared evidence | Two processes sharing the evidence directory both started; concurrent alternating requests (40/40 returned 200) produced a valid chain with 170 events; `recorder.lock` mode was `0600`; second process exited 0 on SIGTERM |
| Offline evidence verification | `watchman evidence verify <dir> --pub receipt.pub --require-signature --strict-permissions --json` returned `VALID` with signatures and no anomalies |
| SIGUSR1 emergency signal | First SIGUSR1 blocked fetch with 403 `kill_switch`; second SIGUSR1 restored 200 access |
| SIGTERM shutdown | Exit 0; process stopped promptly (≤0.01 s observed) |
| Restart and lock release | Restarted process acquired accounting/lock state and started; SIGINT exit 0 |
| Supervised exec | `watchman exec -- /bin/sh -c "echo child-ok"` exited 0, printed `child-ok`, wrote evidence; evidence verified `VALID` (2 events) |
| Timeout process-tree kill | `--timeout 1s --grace-timeout 1s` terminated `/bin/sh` plus `sleep 30`; child PID gone; elapsed 1.03–1.30 s depending on target |
| macOS Seatbelt isolation | `--sandbox --strict` allowed workspace write and rejected write outside workspace (exit 10, no file created) |
| macOS Seatbelt network deny | `sandbox.network_mode=deny` blocked direct child TCP to loopback origin (`/usr/bin/nc -z` failed) |
| Linux sandbox limits | `--sandbox --strict --max-open-files 64 --max-memory-mb 256` ran child with `ulimit -n` output `64` |
| Linux network deny fail-closed | Unprivileged Linux failed before launching child when `sandbox.network_mode=deny` was configured (native arm64: `operation not permitted`; QEMU amd64: `invalid argument`) |

### Observed differences and limits in execution

- Linux amd64 ran under QEMU user-mode on an arm64 kernel. Syscall translation
  produced a different error string for `CLONE_NEWNET` denial (`invalid
  argument`) than native Linux arm64 (`operation not permitted`), but both failed
  closed and did not execute the child. This is not native amd64 validation.
- Linux network namespace isolation with root/`CAP_SYS_ADMIN` was not tested.
  Only fail-closed behavior for an unprivileged process was observed.
- DNS checks used `/etc/hosts`/loopback resolution (`localhost` and
  `127.0.0.1`), not an external resolver or DNS-rebinding scenario.
- The harness does not exercise systemd/launchd service lifecycle, TLS
  interception, container images, Kubernetes manifests, MCP, or remote evidence.
- Repeated runs used an elevated local fetch rate limit
  (`max_requests_per_minute: 5000`) so the test could drive 80+ local fetches
  without hitting the default domain rate limit; this is a test configuration,
  not a product default change.

## 5. Part C: Windows special attention (compile and source review only)

**No Windows execution was performed.** The Windows binary and nine selected
Windows test binaries compiled successfully, but no Windows process, filesystem,
locking, signal, or service behavior is verified at runtime. The following is
source review and must be treated as unverified pending a Windows runner.

| Area | Source evidence | Stage 19 status / risk |
|---|---|---|
| Process termination | `internal/process/supervisor_windows.go`: creates Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, optional process memory limit, assigns process; `killPlatformTree` calls `TerminateJobObject` and `Process.Kill` | Compiled; not executed. Job Object creation/assignment occurs in `applyPostStartPlatformLimits` after `cmd.Start`, so a child that spawns immediately could momentarily precede assignment; needs runtime test |
| Graceful termination | `signalPlatformGraceful` calls `cmd.Process.Signal(os.Interrupt)`. Go 1.26.12 `os/exec_windows.go` supports only `Kill` in `Process.signal` and returns `EWINDOWS` for `Interrupt` | Compiled only; graceful child signal is not delivered by this path. `stopInternal` ignores signal error and still forces Job Object/process termination after grace timeout; prompt graceful shutdown needs a Windows implementation and runtime test |
| File locking | `internal/flightrecorder/lock_windows.go`: `LockFileEx` / `UnlockFileEx` via `kernel32.dll` around each recorder operation | Compiled only; not runtime-tested. This contradicts the prior statement that advisory locks are no-ops; documentation was corrected |
| Filesystem permissions | `internal/secperm/secperm_windows.go`: `Enforced=false`, `TooPermissive` returns false; `internal/config/file_security_other.go` and `internal/cliutil/config_security_other.go` disable POSIX ownership/mode checks | Compiled only; NTFS ACL enforcement is an operator responsibility and was not verified |
| Symlink handling | `internal/securefile/securefile.go` does `os.Lstat` symlink rejection when requested; `open_windows.go` uses `os.OpenRoot` on the parent and opens the base name; `Securefile.Read` verifies `os.SameFile` before/after open. `internal/flightrecorder/open_other.go` falls back to `os.OpenFile`; `storage.go` performs Lstat and SameFile checks but has no `O_NOFOLLOW` equivalent on Windows | Compiled only; final symlink/TOCTOU behavior on Windows reparse points is unverified |
| Path normalization | Uses `filepath.Clean`, `os.OpenRoot` directory containment, `ValidateWorkspace`, and Windows long-path/volume behavior inherited from Go | Compiled only; not executed |
| Service lifecycle | No Windows service manager, installer, or service wrapper exists; CLI is a foreground console process. `internal/cli/runtime/signal_other.go` handles only `os.Interrupt` for shutdown and returns no kill-switch signals | Compiled only; Windows service lifecycle is not supported or tested |

Windows-specific test compilation:

- `internal/process` (includes `phase16_windows_test.go`), `internal/securefile`
  (includes `phase16_windows_test.go`), `internal/flightrecorder`,
  `internal/config`, `internal/cli/runtime`, `internal/cliutil`,
  `internal/enforce`, and `cmd/watchman` compiled as 8 Windows test binaries.
- `internal/secperm` has no test files.
- These tests were not run; compilation does not verify Windows runtime behavior.

## 6. Part D: macOS and Linux

Observed runtime results for macOS arm64, Linux arm64, and Linux amd64 (QEMU):

- **Signals:** `SIGUSR1` toggled the emergency kill switch on and off on all
  three executed targets. `SIGTERM` and `SIGINT` each exited 0. Windows
  `signal_other.go` has no `SIGUSR1` path and uses `os.Interrupt` only.
- **Filesystem permissions:** config `0664` and symlinked config were rejected;
  evidence directories were `0700`; evidence and lock files were `0600`;
  symlinked evidence directory was rejected on startup.
- **File locking:** the recorder takes a per-write advisory lock and reloads
  the chain head. Two processes sharing one evidence directory concurrently
  served 40/40 requests and produced a `VALID` 170-event signed chain with a
  `0600` `recorder.lock`. This was verified on macOS and Linux (native arm64
  and emulated amd64).
- **Process isolation:** `watchman exec` ran a child and wrote valid evidence.
  Timeouts killed the child process group/tree and left no live child PID.
  macOS Seatbelt allowed workspace writes and denied outside-workspace writes,
  and `network_mode=deny` blocked direct child TCP. Linux applied `RLIMIT_NOFILE`
  (child saw `ulimit -n` 64) under `--sandbox --strict`.
- **Network restrictions:** metadata destination `169.254.169.254` was blocked
  with 403 `ssrf_metadata` on all executed targets; allowed loopback fetch
  returned 200.
- **DNS behavior:** `localhost` resolved and passed the loopback allowlist on
  all executed targets; `127.0.0.1` literal was allowed. External DNS and
  DNS-rebinding behavior were not runtime-tested in this stage.
- **File descriptor management:** 40 sequential requests left FD counts
  unchanged on all executed targets (macOS 14→14; Linux 8→8).

## 7. Part E: Support claims comparison

| Document claim | Stage 19 finding | Action taken |
|---|---|---|
| `docs/platform-support.md`: macOS arm64 "binary version smoke tested locally; no macOS CI runner yet" | Stage 19 ran 26/26 runtime checks natively on macOS 27.3 arm64. No macOS CI runner exists in workflows. | Updated table and macOS limitation wording |
| `docs/platform-support.md`: macOS amd64 "compile only; no macOS runner runtime test" | Cross-build, reproducibility, and compile checks passed; runtime not executed (Rosetta absent). | Kept compile-only label; clarified reason |
| `docs/platform-support.md`: Linux amd64 "primary CI test target, race tests, container smoke on Linux runner" | Workflow configuration runs tests/race/container smoke on `ubuntu-24.04`; GitHub CI was not run locally. Stage 19 local Linux amd64 runtime ran only under QEMU user-mode emulation on arm64. | Clarified distinction between CI configuration, emulated local run, and native amd64 runtime |
| `docs/platform-support.md`: Linux arm64 "compile/build only; no native arm64 runtime test in CI" | CI statement still true; Stage 19 ran 26/26 runtime checks natively on an Ubuntu 25.10 arm64 Lima VM. | Updated runtime status; retained no-arm64-CI-runtime statement |
| `docs/platform-support.md`: Windows amd64 "compile only; no Windows runner runtime test" | Binary and 9 test binaries compile; no Windows runtime executed. | Kept compile-only label; added Windows source-review findings |
| `docs/platform-support.md`: "static Go builds" / "static binary; no C library" | Linux ELF static and Windows PE console binaries are static; macOS Mach-O links Apple system libraries only. | Corrected wording to distinguish macOS system library linkage |
| `docs/platform-support.md`: macOS "Seatbelt is not a network sandbox" | Source and runtime test show `sandbox.network_mode=deny` uses Seatbelt `(deny network*)` to block child TCP; it is all-or-nothing, not per-rule network policy. | Corrected wording |
| `docs/platform-support.md`: Windows "POSIX file modes and advisory locks are no-ops" | POSIX mode/owner checks are no-ops, but `lock_windows.go` implements per-write `LockFileEx`; Windows locking is not runtime-tested. | Corrected wording and added untested status |
| `docs/platform-support.md`: no Windows installer/service/package manager | No Windows service wrapper or installer found in source; console CLI only. | Documented service lifecycle as unsupported/unverified |
| `docs/platform-support.md`: `js/wasm` compiles but cannot spawn subprocesses and is not a release artifact | `go build ./...` and CLI build passed; `supervisor_wasm.go` returns `ErrUnsupported` for subprocess controls; no release artifact. | Consistent; kept compile-only label |
| `docs/platform-support.md`: container/Kubernetes claims from Stage 17 | Not re-run in Stage 19; Linux binaries were validated, not container images or manifests. | Added Stage 19 scope note |
| `README.md`: pre-release; requirements "macOS, Linux or Windows with relevant platform-specific security limitations observed"; Windows NTFS ACL limitation; Linux isolation limitation; JavaScript/WASM compilation limitation; cross-platform compilation checks | All checked statements are consistent with Stage 19 evidence. README does not claim full runtime support for Windows, macOS amd64, or Linux amd64. | No README change required |

### Unsupported or unverified versions and behaviors

- **Windows amd64 runtime:** unverified for all runtime features. Graceful
  child signaling, Job Object tree termination, `LockFileEx`, symlink/reparse
  handling, NTFS ACL behavior, and console/service lifecycle are unexecuted.
- **macOS amd64 runtime:** unverified. Only compilation was performed.
- **Linux amd64 native runtime:** not independently verified on native amd64
  hardware in Stage 19; only QEMU user-mode execution on arm64 was performed.
- **Linux arm64 CI runtime:** still absent from workflow configuration; local
  Ubuntu 25.10 VM validation does not cover every distribution or kernel.
- **Linux network namespace isolation:** root/`CAP_SYS_ADMIN` path was not
  tested; only unprivileged fail-closed behavior was observed.
- **js/wasm and WASI:** compile-only; subprocess execution and POSIX file-mode
  enforcement are unavailable/unsupported as documented.
- **Windows arm64, 32-bit targets, and other architectures:** not release
  targets; only five target triples were built.
- **macOS code signing/notarization, Gatekeeper, and installer behavior:** not
  tested; release binaries are not signed or notarized per documentation.
- **Container/Kubernetes runtime claims:** Stage 17 scope; not revalidated in
  Stage 19.

## 8. Remediation and follow-up work

Documentation changes in this stage:

- Updated `docs/platform-support.md` with Stage 19 verification status, report
  link, corrected macOS static/linking wording, corrected Seatbelt network
  wording, corrected Windows locking wording, and explicit Windows unexecuted
  runtime risks.

Code changes:

- None. No platform-specific security protection was weakened, relaxed, or
  bypassed to obtain compatibility. All executed targets passed without
  production code changes.

Recommended remediation before stronger support claims:

1. Add a Windows CI runner to execute the Windows test binary set and the
   runtime harness: Job Object termination, graceful child signaling,
   `LockFileEx` concurrency, NTFS ACL/ownership behavior, symlink/reparse point
   handling, console shutdown, and path normalization.
2. Address the Windows graceful child signal path (`os.Interrupt` is not
   supported by Go `Process.Signal` on Windows) with a tested console/Job
   mechanism, while retaining forced Job Object teardown after the grace window.
3. Add a native macOS amd64 runner (or documented Rosetta runner) to close the
   remaining macOS architecture gap.
4. Run the runtime harness on a native Linux amd64 runner and add a native
   Linux arm64 runtime job, keeping the existing Linux amd64 race/container
   jobs.
5. Add root/`CAP_SYS_ADMIN` tests for Linux `sandbox.network_mode=deny` and
   verify the network namespace blocks child TCP while failing closed without
   the capability.
6. Test external DNS resolvers, DNS-rebinding cases, and at least one additional
   Linux distribution/kernel version.
7. Revalidate container images for both Linux architectures and add Windows
   service lifecycle support only with explicit requirements and tests.
8. Keep release artifact signing/provenance verification (`verify-release.sh
   --strict` with cosign/attestations) in CI; Stage 19 verified checksums,
   manifest, dependencies, and SBOMs locally without strict authenticity checks.
