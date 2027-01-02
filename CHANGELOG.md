# Changelog

All notable changes to Watchman are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Version numbers follow [Semantic Versioning](https://semver.org/).
Release tags use the form `vMAJOR.MINOR.PATCH`.

## [Unreleased]

## [0.2.0] - 2027-01-02

### Fixed

- Fixed `scripts/release-build.sh` emitting `dirty_tree: no`/`yes` instead of `dirty_tree: false`/`true`, which caused `scripts/verify-release.sh` in `Release build / Build and attest binaries` to fail on `v0.1.0`.
- Shortened `action.yml` description from 143 to 104 characters so GitHub Marketplace Action publishing validation (`< 125` characters) passes.

### Added

- **Hybrid Post-Quantum Cryptography (`internal/pqcrypto`, `watchman pq`)** built solely on Go 1.26 stdlib (zero new dependencies):
  - RFC 9180 HPKE hybrid KEM sealing: `mlkem768-x25519-shake256-aes256gcm` and `mlkem1024-p384-hkdfsha384-aes256gcm`.
  - Pure-Go NIST FIPS 205 `SLH-DSA-SHAKE-128f` stateless hash-based signatures (`crypto/sha3.NewSHAKE256`).
  - Dual-signature hybrid envelopes (`watchman.hybrid-sig/v1`) enforcing strict AND verification over `Ed25519` + `SLH-DSA-SHAKE-128f` and domain-separated `SHA-256 || SHA3-256`.
  - Documentation in `docs/cryptography.md` (with honest non-overclaiming note on external NIST ACVP validation).
- **RFC 9162 Dual-Hash Merkle Transparency Log (`internal/transparency`, `watchman evidence merkle`)** with `0x00`/`0x01` domain separation, dual `SHA-256` + `SHA3-256` roots, inclusion proofs, append-only consistency proofs, and optional Ed25519 / Hybrid PQ Signed Tree Heads.
- **Recursive Archive Peeling (`internal/scanner/peel.go`)** wired into `decodeOnce`: bounded depth/byte/entry extraction of `gzip`, `zlib`, `bzip2`, `zip`, and `tar` wrappers inside encoded views, plus fail-closed incomplete signaling for `zstd`, `xz`, `7z`, `rar`, `lz4`, and encrypted ZIP members.
- **End-to-end Mediation Envelopes**: redirect `hop` counter injection in `/fetch` `CheckRedirect` and signed `_meta["ai.watchman/mediation"]` injection in MCP `tools/call`.
- **Browser WASM Verifier (`cmd/watchman-verifier-wasm`)** sharing `internal/verifiercore` for zero-server offline verification of DSSE v1, Hybrid PQ signatures, and RFC 9162 Merkle inclusion proofs.
- Expanded `cmd/watchman-bench` to **50 offline vectors** adding archive evasion, hybrid PQ KEM/signatures, Merkle split-view detection, and mediation envelope checks.

## [0.1.0] - 2027-01-02

### Added

- Signed outbound **Mediation Envelope** (`internal/mediation`, `Watchman-Mediation` RFC 8941 Structured-Fields Dictionary header) with optional Ed25519 signing, `/fetch` and forward proxy injection, and `watchman mediation verify`.
- Standalone evaluation-plane **Scan API** (`internal/scanapi`, `watchman scan-api`) serving `POST /api/v1/scan` (`url`, `dlp`, `prompt_injection`, `unicode`, `control_file`, `tool_call`) with constant-time bearer auth, peer-IP brute-force rate limiting, and duplicate-key JSON rejection.
- Zero-config agent launcher **`watchman wrap -- <command> [args...]`** spinning up an ephemeral loopback proxy with sanitized env, loopback-only `NO_PROXY`, process supervision, and optional Landlock/seccomp confinement.
- Linux **Landlock ABI v1–v4** filesystem/TCP confinement and architecture-verified (`amd64`/`arm64`) **seccomp-BPF** syscall and socket filtering inside the pre-exec helper before `execve`.
- Native **OpenTelemetry OTLP/HTTP JSON** (`/v1/logs`) exporter (`emit.otlp`) with credential scrubbing, bearer-token auth, custom CA support, configurable timeout, and `allow_private_networks`.
- **Denial-of-Wallet budgets & runaway loop circuit breaker** (`internal/budget`) across MCP and `enforce.Engine` with atomic hot reload.
- Signed **Learn-and-Lock behavioral contracts** (`internal/contract`, `watchman contract learn|sign|verify|inspect`) using RFC 8785 JCS and Ed25519 `contract-compile-signing` keys.
- Per-session **taint auto-escalation** (`internal/mcp/inspect.go`), escalating repeated tainted-output exfiltration attempts from `warn` to `block`.
- Live read-only, CSP-hardened, bearer-authenticated **`watchman evidence serve`** console.
- Strict parent **`forward_proxy.egress_proxy`** chaining with zero direct fallback (`egress_proxy_failed`), MCP control-file write guardrails (`internal/mcp/policy/control_files.go`), and `watchman mcp integrity` Ed25519 manifests.
- **SARIF 2.1.0** (`watchman scan --format sarif`), **`watchman git scan-diff`**, **`watchman doctor`**, **`watchman discover`**, reusable **`action.yml`**, **RFC 8785 JCS / DSSE v1 / in-toto v1** receipt envelopes, offline HTML reports, standalone **`cmd/watchman-verifier`**, **`cmd/watchman-bench`** (40-vector zero-network corpus), Helm chart (`deploy/helm/watchman`), and `.goreleaser.yaml`.
- Stage 23 critical integrity improvements: signed schema v2 receipt metadata with fail-closed correction receipts, strict release verification with negative tests, complete release artifact reproducibility, suspended-launch Windows Job Object supervision, Linux pre-exec rlimit helper, and lifetime-exclusive flight-recorder writer ownership.
- Open-source governance files: contribution guide, code of conduct, issue and pull request templates, and CODEOWNERS.
- Phase 9 security audit, remediation, adversarial validation, and closure reports.
- Phase 10 release-engineering tooling: consistent Go toolchain pinning, cross-platform build target, reproducible-build checks for all supported targets, and release verification metadata checks.
- Release artifact metadata: `watchman_<VERSION>_release-manifest.json`, `watchman_<VERSION>_dependencies.txt`, and container Buildx metadata in the release workflow.
- Platform support and versioning documentation.
- Public launch readiness audit checklist in `docs/launch-readiness-audit.md` with a NOT READY decision pending owner approval and open release blockers.
- Review-only public launch materials in `docs/public-launch-materials.md` for the first release.
- Review-only first public release execution plan in `docs/first-release-execution-plan.md`.

### Changed

- Repository maintenance: all 32 fuzz targets now run in CI and the nightly schedule; CI, release verification, and historical report documentation were corrected; generated build artifacts were cleaned.
- Documentation consistency review: corrected phase labels, internal-review wording, Compose upgrade instructions, and release-artifact command examples; updated current positioning and added the documentation validation report.
- README release status and configuration example wording were corrected during the public launch materials review.
- README project status now covers Phases 9 through 13 and links the maintenance report.
- MCP HTTP listener hardening, evidence fail-closed default, and MCP scanning defaults (Phase 9.2).
- Response scanning exemptions no longer skip immutable core prompt-injection rules (Phase 9.3).
- The module now records the supported Go toolchain with a `toolchain` directive.
- Release artifacts require full 40-character commit identifiers and include verified build metadata.

### Fixed

- F22-06 evidence fidelity: remote `fail_closed` failure after an allowed operation now appends a signed BLOCK/blocked correction receipt with structured supersession metadata; legacy v1 receipts remain verifiable.
- F22-03 release verification: rejects dirty builds, missing/duplicate/unexpected checksums or artifacts, and binds exact cosign identity, issuer, release workflow, tag, and commit attestations.
- F22-04 SBOM reproducibility: `cyclonedx-gomod` is installed with `-trimpath`, and CI verifies the full release artifact set across independent clean environments.
- F22-05 process supervision: Windows launches suspended and resumes after Job Object assignment with CTRL_BREAK graceful stop; Linux applies rlimits through a pre-exec helper with handshake.
- GO-2026-7150 dependency advisory: upgraded `github.com/gobwas/ws` to v1.6.0.
- Single-writer evidence storage: non-blocking lifetime-exclusive OS writer lock, in-process owner registry, diagnostic lease with crash recovery; second live writer fails with `ErrWriterActive`.
- Broken local `file://` links in the Phase 7 gap analysis now use repository-relative paths.
- Local machine paths in historical security and release reports were replaced with neutral descriptions.
- F9.3-01: `response_scanning.exempt_domains` bypassed immutable core prompt-injection patterns.

## Release notes process

- Add entries under `Unreleased` as changes merge.
- For a release, rename `Unreleased` to the release version and date, then start a new `Unreleased` section.
- Release notes must call out security fixes, breaking changes, platform changes, and known limitations.
- Do not publish a release until the project-owner sign-off and release workflow checks complete.
