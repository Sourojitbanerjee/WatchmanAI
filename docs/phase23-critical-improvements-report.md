# Stage 23 Critical Architecture and Integrity Improvements Report

Date: 2026-12-26

Baseline commit: `16e46ae06fb6abc256fe4e5d3fa9407a7497f20a` (worktree was clean before Stage 23).
No commit, push, tag, or publication was performed. No frontend, website, or React files were changed.

## 1. Findings

### F22-06: fail-closed remote evidence left an allowed final record

`internal/enforce/engine.go` appended the local receipt before forwarding it to
remote sinks. If remote delivery failed under `delivery_policy: fail_closed`, the
caller received an `evidence_failure` error and the operation was blocked, but
the durable signed receipt chain still ended with the initial `ALLOW`/`allowed`
record. The chain therefore did not state the operation's final blocked outcome,
and the receipt schema had no signed structured metadata for a superseding
correction record.

### F22-03: release verification accepted bypasses

`scripts/verify-release.sh` did not reject `dirty_tree: true`, accepted a
`cosign` identity regex matching `refs/heads/*`, did not bind GitHub
attestations to the expected workflow, tag ref, or commit digest, did not reject
duplicate checksum entries or unexpected release artifacts, and did not require
`--commit` in strict mode.

### F22-04: SBOM tool self-hash caused non-reproducible SBOMs

`cyclonedx-gomod` was installed without `-trimpath`. Its binary hash in each
SBOM's `metadata.tools` depended on local build paths and module-cache location,
so independent clean builds could produce different SBOM bytes even when the
application binaries matched. The previous reproducibility check compared only
five binaries, not archives, SBOMs, manifest, dependency inventory, build-info,
or checksums.

### F22-05: process supervision races and gaps

- Windows started the child immediately and assigned the Job Object afterward,
  allowing child code to run before Job limits and tree-kill containment applied.
- Windows graceful stop used `os.Interrupt`, which Go's Windows
  `Process.Signal` does not support, so graceful stop was ineffective.
- Linux applied `prlimit64` after start, allowing the target to allocate files,
  descriptors, or memory before limits took effect.

### Priority 5: GO-2026-7150

`github.com/gobwas/ws` was pinned at `v1.5.0`. GO-2026-7150 affects
`wsflate` (unbounded inflate memory amplification) and is fixed in `v1.6.0`.
Watchman imports `ws` and `wsutil`, not `wsflate`, but the module version was
still affected and required upgrade review.

### Priority 6: per-write recorder lock did not enforce single writer

The flight recorder acquired `recorder.lock` around each reload/append and
released it afterward. Two cooperating processes could both start and alternate
writes. The runtime did not reject a second live writer at startup, leaving
single-writer isolation to deployment policy (`replicas: 1`, `ReadWriteOnce`,
`Recreate`) alone.

## 2. Architectural decisions

1. **Receipt schema v2 with signed structured evidence metadata**:
   - Current schema version is `2`; legacy schema `1` remains decodable and
     verifiable using the original v1 domain prefixes.
   - New receipts hash and sign with v2 domain prefixes:
     `watchman-receipt-core-v2\x00` and `watchman-receipt-sig-v2\x00`.
   - Added versioned `evidence_metadata` (`version: 1`) with closed values for
     `finalization: remote_delivery_failure`, `supersedes_receipt_id`,
     `supersedes_receipt_hash`, and `delivery_policy`.
   - When remote delivery fails under `fail_closed` for an initially allowed
     operation, the engine appends a second signed receipt for the same
     operation with `verdict: BLOCK`, `outcome: blocked`,
     `reason_code: evidence_failure`, and metadata that supersedes the allowed
     receipt, then returns the original `evidence_failure` error (joined with
     any correction-append error). The append-only chain keeps the original
     receipt for audit history. Emergency `KILL_SWITCH`/`CONTAIN` precedence is
     unchanged.

2. **Fail-closed release verification**:
   - Local validation requires a complete five-target release set, exactly one
     checksum entry per expected artifact, no duplicate or unexpected checksum
     entries, no unexpected top-level files, regular non-symlink files,
     `dirty_tree: false` in build-info and manifest, matching full source
     commit, tag bound exactly to `v<version>`, matching manifest/dependency/
     build-info metadata, and SBOM revision/version binding.
   - Strict mode requires `--commit`, exact cosign
     `--certificate-identity https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v<version>`,
     exact issuer `https://token.actions.githubusercontent.com`, and for every
     archive and SBOM `gh attestation verify` with `--repo`,
     `--signer-workflow <repo>/.github/workflows/release.yml`,
     `--source-ref refs/tags/v<version>`, `--source-digest <commit>`,
     `--predicate-type https://slsa.dev/provenance/v1`, and
     `--deny-self-hosted-runners`.

3. **SBOM reproducibility without dropping provenance**:
   - `scripts/release-build.sh` now installs pinned `cyclonedx-gomod@v1.12.0`
     with `go install -trimpath`.
   - The SBOM still includes `metadata.tools` with the tool binary hash; the
     hash is now path-independent. The experiment with two separate
     `GOMODCACHE`/`GOCACHE`/`GOPATH` installs produced identical tool SHA-256
     `82346c929771e01ea19dcfaf97a146c6932611b6ae81059a28dd728f67ee3a2e`.
   - `scripts/check-reproducibility.sh` now builds the complete release set in
     two independent clean source trees with separate `GOCACHE`, `GOMODCACHE`,
     `GOPATH`, and `HOME`, creates deterministic clean git metadata needed by
     `cyclonedx-gomod`, and compares all 14 output files byte-for-byte.

4. **Platform process supervision**:
   - Windows creates children with `CREATE_SUSPENDED` and
     `CREATE_NEW_PROCESS_GROUP`, assigns the suspended process to the configured
     Job Object, and resumes it with `ntdll!NtResumeProcess`. Failures terminate
     the suspended process rather than leaving a stuck child. Graceful stop uses
     `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid)`.
   - Linux wraps children requiring limits with a self-exec pre-exec helper
     (`os.Executable()` plus a private argv marker handled in package init).
     The helper applies `setrlimit` for core, nofile, fsize, and address space,
     writes `OK` over a handshake pipe, closes the status descriptor on exec
     (`CLOEXEC`), and `execve`s the target. The parent waits for the handshake
     before returning from `Start`; helper errors fail closed. `Setpgid`,
     `PR_SET_PDEATHSIG`, and `CLONE_NEWNET` remain configured unchanged on the
     helper/target process.

5. **Lifetime-exclusive recorder ownership**:
   - `Open` registers the canonical directory in an in-process active-writer
     registry and acquires a non-blocking exclusive OS lock (`flock(LOCK_EX|LOCK_NB)`
     on Unix; `LockFileEx` with `LOCKFILE_FAIL_IMMEDIATELY` on Windows). The lock
     is held until `Close` or process exit. A second live writer fails with
     `ErrWriterActive` before touching the active writer's lease.
   - Added diagnostic `recorder.lease` with `schema_version`, `owner_id`, `pid`,
     `hostname`, `started_at_utc`, `lock_authority: os_file_lock`, and
     `lease_authority: diagnostic_only`. Lease contents and timestamps are never
     used for ownership. Clean `Close` removes the lease; after a crash the OS
     releases the lock and the next `Open` atomically replaces the stale lease.
   - Removed per-write file-lock acquisition; `Recorder.mu` serializes goroutines
     sharing one lifetime-owned handle.

6. **Dependency upgrade**:
   - Upgraded `github.com/gobwas/ws` from `v1.5.0` to `v1.6.0` and tidied
     `go.sum`. GO-2026-7150 is fixed in this version.

## 3. Source changes

- `internal/receipt/receipt.go`, `internal/receipt/signing.go`: schema v2,
  versioned structured `evidence_metadata`, validation, v1/v2 domain-separated
  hashing and signing, legacy v1 compatibility, metadata secret-safety checks.
- `internal/enforce/engine.go`: appends signed blocked correction receipt with
  supersession metadata on fail-closed remote delivery failure for allowed
  operations; preserves original `evidence_failure` error.
- `scripts/verify-release.sh`: complete strict validation rewrite.
- `scripts/release-build.sh`: deterministic `go install -trimpath` for SBOM tool.
- `scripts/check-reproducibility.sh`: complete release artifact comparison across
  independent clean environments.
- `Makefile`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`:
  added `verify-release-test`; CI runs full reproducibility and negative tests;
  security assurance includes negative tests; release source job runs negative
  tests.
- `internal/process/supervisor.go`, `supervisor_darwin.go`,
  `supervisor_linux.go`, `supervisor_other_unix.go`, `supervisor_windows.go`,
  `supervisor_wasm.go`: platform launch hook refactor, Linux pre-exec helper,
  Windows suspended Job Object launch and CTRL_BREAK graceful stop.
- `internal/flightrecorder/entry.go`, `recorder.go`, `lock_unix.go`,
  `lock_windows.go`, `storage.go`: lifetime non-blocking lock, registry,
  diagnostic lease, safe lease path replacement, `ErrWriterActive`, recovery tests.
- `go.mod`, `go.sum`: `github.com/gobwas/ws v1.6.0`.
- Documentation updated: `docs/evidence-format.md`,
  `docs/evidence-verification.md`, `docs/evidence-architecture.md`,
  `docs/remote-evidence.md`, `docs/security-model.md`,
  `docs/security-review/README.md`, `docs/flight-recorder.md`,
  `docs/platform-support.md`, `docs/known-limitations.md`,
  `docs/container-security.md`, `docs/deployment-kubernetes.md`,
  `docs/artifact-verification.md`, `docs/release-engineering.md`,
  `docs/reproducible-builds.md`, `docs/sbom-and-provenance.md`,
  `docs/ci-security.md`, `docs/first-release-execution-plan.md`,
  `docs/response-streaming-security.md`, `CHANGELOG.md`.

## 4. Tests added

- `internal/receipt/receipt_test.go`:
  - `TestReceiptSchemaV1CompatibilityUsesLegacyDomainPrefixes` verifies legacy
    v1 canonical bytes, hash prefix, signature prefix, decode, and signature.
  - `TestReceiptV2StructuredEvidenceMetadataIsSignedAndValidated` verifies
    metadata round-trip, tamper invalidation, v1 metadata rejection, unsupported
    metadata version, and missing supersession link rejection.
- `internal/enforce/phase6_remote_test.go`:
  - `TestFailClosedForwarderFailureAppendsSignedBlockedCorrection` checks two
    valid signed receipts, final `BLOCK`/`blocked`/`evidence_failure`, metadata
    link to superseded receipt, chain linkage, and distinct event ID.
- `internal/evidence/evidence_test.go`: schema version replacement uses current
  schema constant for unsupported-version test.
- `scripts/test-verify-release.sh`: valid strict/non-strict tests plus negative
  tests for dirty build-info/manifest, missing/duplicate/unexpected checksums,
  unexpected file, checksum mismatch, missing artifact, symlink artifact,
  manifest/dependency/SBOM metadata mismatch, duplicate manifest key, corrupt
  JSON, missing strict commit, tag mismatch, wrong issuer, wrong signer
  identity (branch ref), wrong workflow, branch attestation ref, wrong commit,
  wrong predicate, cosign failure, single attestation failure, missing bundle,
  and missing strict tools. Fake `cosign`/`gh` also assert exact arguments.
- `internal/flightrecorder/recorder_test.go` updated dual-writer expectations to
  assert `ErrWriterActive`; added
  `TestFlightRecorderWriterLeaseDiagnosticsStaleLeaseAndUnsafePath`.
- `internal/flightrecorder/recorder_unix_test.go` added crash helper test and
  `TestFlightRecorderCrashRecoveryAndStaleLeaseReplacement` using a real child
  process that exits without `Close`, leaving a stale lease and kernel lock
  released.
- `internal/process/rlimit_linux_test.go`: Linux-only test that runs a child
  with limits and checks inherited `ulimit -n`, `-c`, and `-f` values. This test
  was compile-verified cross-platform from macOS but not run on Linux locally.

## 5. Before/after behavior

| Area | Before | After |
|------|--------|-------|
| Fail-closed remote evidence failure after allowed operation | Returned `evidence_failure`; final local signed receipt remained ALLOW/allowed | Appends signed BLOCK/blocked correction receipt with signed `evidence_metadata` superseding the allowed receipt; returns joined error on correction failure |
| Receipt schema | v1 only | v2 current; v1 legacy verification preserved; v2 metadata signed |
| Dirty release tree | Not rejected by verifier | Rejected in build-info and manifest |
| Checksums | Missing/unlisted/unexpected entries not fully rejected | Exact expected set, one entry each, duplicates/unexpected/missing rejected |
| Cosign identity | Regex allowed tags or heads | Exact tag-bound identity and exact issuer |
| GitHub attestation | `--repo` only | Exact repo, signer workflow, tag source-ref, source commit digest, SLSA v1 predicate, deny self-hosted |
| Complete release reproducibility | Binaries only compared; SBOM tool hash path-dependent | All 14 artifacts compared across two clean environments with separate caches; tool installed with `-trimpath` |
| Windows Job Object | Post-start assignment race; `os.Interrupt` ineffective | Suspended launch, assign Job, `NtResumeProcess`; CTRL_BREAK graceful stop |
| Linux limits | `prlimit64` after start | Pre-exec self-helper applies limits then handshake then execs target |
| Recorder ownership | Per-write advisory lock; two writers could interleave | Lifetime non-blocking exclusive lock + process registry; second writer fails `ErrWriterActive`; crash lock recovery and stale lease replacement |
| `gobwas/ws` | v1.5.0 | v1.6.0 |

## 6. Tests executed

Local host: macOS arm64, Go `go1.26.12`.

- `go test -count=1 ./...`: PASS.
- `go vet ./...`: PASS.
- `go test -race -count=1 ./...`: PASS.
- `make security-assurance`: PASS (includes toolchain, source headers,
  deployment security, drift, `verify-release-test`, `go vet`, race suite).
- `make verify-release-test` (strict release verification negative suite):
  PASS; all positive/negative cases passed.
- `make verify-repro`: PASS; complete 14-artifact release set matched
  byte-for-byte across two independent clean environments with separate
  `GOCACHE`, `GOMODCACHE`, `GOPATH`, and `HOME`.
- `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...`: PASS,
  `No vulnerabilities found.`
- `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...`: PASS (exit 0, no
  findings).
- `./scripts/check-source-headers.sh`, `./scripts/check-toolchain-consistency.sh`,
  `./scripts/check-deployment-security.sh`, `./scripts/check-security-drift.sh`:
  PASS.
- `go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12`: PASS (exit 0,
  no workflow findings).
- Cross-compilation of `internal/process` and `cmd/watchman` for
  `linux/amd64`, `windows/amd64`, `darwin/arm64`, and `js/wasm`: PASS.
- Not run locally: real GitHub-hosted cosign signature or attestation
  verification; Docker/container smoke; native Linux rlimit runtime test
  (Linux-only test added and compile-checked only on macOS); native Windows
  runtime tests; native Linux network namespace tests.

Final check log result: `FINAL_EXIT=0` (all commands above completed
successfully in the final run).

## 7. Remaining risks

1. **Platform runtime validation gap**: Windows suspended Job Object/CTRL_BREAK
   behavior and Linux pre-exec rlimit helper have no native runtime execution in
   this environment. They compile and the Linux test is written for Linux CI,
   but native runtime validation is still required before claiming platform
   parity.
2. **Receipt schema v2 adoption**: existing external verifiers that accept only
   schema 1 will reject new schema v2 receipts. Watchman's verifier accepts v1
   and v2, but downstream consumers must update.
3. **Remote correction visibility**: if remote delivery is unavailable, the
   correction receipt is local-only until later reconciliation; a remote archive
   may show only the superseded allowed receipt at that moment.
4. **Advisory locks on network filesystems**: lifetime locking relies on OS POSIX
   lock semantics. Network/distributed filesystems can have weak or missing lock
   guarantees, so `replicas: 1`, `ReadWriteOnce`, and `Recreate` remain required.
5. **Windows recorder lock runtime**: lifetime non-blocking `LockFileEx` is
   compiled, not runtime-tested.
6. **Release signing path**: `cosign` and `gh` were simulated with strict fake
   shims for negative tests; real GitHub OIDC signing and attestations must be
   verified in a hosted release run.
7. **Follow-up schema work**: streaming and inspection markers still use signed
   `reason` text; schema v2 `evidence_metadata` is currently used for evidence
   finalization metadata. Expanding structured metadata to streaming/inspection
   fields would require a new metadata version.
8. **No independent audit**: this work is repository engineering validation, not
   an independent security audit.

## 8. Acceptance criteria

| Criterion | Status |
|---|---|
| F22-06 final signed record represents blocked outcome on fail-closed remote failure | Met with correction receipt; tests added and pass |
| Canonical JSON, domain-separated hashing, Ed25519 signatures, v1 verification compatibility, fail-closed semantics preserved | Met; v1/v2 compatibility tests pass |
| Versioned structured evidence metadata introduced | Met (`evidence_metadata` v1 in receipt schema v2) |
| Strict verifier rejects dirty tree, missing/duplicate/unexpected checksums/artifacts, wrong identity/issuer/workflow/commit/tag/attestation binding | Met; negative tests pass |
| Complete release artifacts reproducible across independent clean environments; SBOM provenance consequence documented; CI test added | Met; `make verify-repro` passes; docs updated; CI wired |
| Windows post-start race fixed, Windows graceful stop improved, Linux limits applied before target executes without weakening isolation | Implemented and cross-compiled; native runtime validation remains open |
| GO-2026-7150 evaluated; `gobwas/ws` upgraded and security tests rerun | Met (`v1.6.0`, govulncheck clean, tests pass) |
| Lifetime-exclusive evidence writer ownership with crash recovery and stale lease protection; no unreliable distributed lock | Met; process-crash test and lease tests pass |
| No frontend/website/React changes | Met |
| No tests removed, no vulnerabilities suppressed, no fabricated results, no independent audit claimed | Met |
| `go test ./...`, `go test -race ./...`, `go vet ./...`, security assurance and release verification suites run | Met; all passed |
| No commit, push, tag, or publication | Met |

## 9. Project-owner approval items

1. Approve receipt schema v2 as the new current format, including downstream
   verifier adoption and the local-only nature of fail-closed correction receipts
   while remote delivery is unavailable.
2. Approve the stricter release gate: exact tag-bound cosign identity, exact
   issuer, required `--commit`, full attestation workflow/ref/digest/predicate
   binding, and `--deny-self-hosted-runners`. If self-hosted release runners are
   ever required, this policy must be revisited explicitly.
3. Approve `github.com/gobwas/ws v1.6.0` dependency upgrade and record it in the
   release dependency review.
4. Approve `recorder.lease` as diagnostic metadata and `ErrWriterActive` failure
   behavior for a second live writer; confirm deployment tooling treats a second
   writer failure as a startup failure and does not mount one evidence volume in
   multiple workloads.
5. Accept the remaining platform validation gap until native Windows and Linux
   runtime suites execute, and authorize a hosted release workflow dry run to
   validate real cosign/attestation behavior.
