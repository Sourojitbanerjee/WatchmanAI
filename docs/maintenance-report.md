# Repository Maintenance Review

- Date: 2026-12-22.
- Branch: `main`.
- Baseline commit: `f5469ea` plus uncommitted Phase 9 to Phase 13 changes.
- Scope: repository hygiene, documentation links, examples, CI workflow
  consistency, dependency update process, license and attribution, generated
  files, GitHub issue and PR configuration, test organization, development
  tooling, and build/deployment instructions.
- Result: verified problems fixed. No files were removed except generated build
  outputs and Python cache files. No commit, tag, push, or release was made.

## Summary of fixes

| Area | Finding | Action |
|---|---|---|
| Internal documentation links | `docs/phase7-gap-analysis.md` had 12 `file://` links to a local checkout. | Replaced them with repository-relative `../internal/...` links. |
| Local machine paths | The Phase 7 gap analysis named a local archive path, and the release candidate report named a local Docker socket path. | Replaced both with neutral descriptions. No user-specific path remains in project files. |
| Artifact verification docs | `docs/artifact-verification.md` had a duplicate, contradictory sentence about non-strict mode. It also told users to download one platform while the checksum file and `verify-release.sh` require the full five-platform set. | Kept one accurate non-strict explanation. Updated the download and macOS checksum instructions to require all release assets or a filtered checksum copy. |
| CI documentation | `docs/ci-security.md` said there were two workflows and omitted `security-continuous.yml`. Its permission summary did not describe the release workflow write permissions. | Documented all four workflows, their triggers, concurrency behavior, and permission boundaries. |
| Fuzz scheduling | 32 fuzz functions existed, but only 24 were scheduled. `docs/fuzzing.md` documented 19, and CI omitted eight existing targets. | Added the eight targets to `Makefile`, `ci.yml`, and `fuzz-scheduled.yml`. Documented all 32 in `docs/fuzzing.md`. Updated target counts in `CONTRIBUTING.md` and `docs/security-review/README.md`. |
| Gitleaks documentation | `.gitleaks.toml` and related docs described only one allowlist, but the file has narrow allowlists for DLP and content-entropy fixtures. | Corrected the comments and docs to match the actual allowlists. |
| Security testing docs | `docs/security-testing.md` was outdated about all fuzz targets running in CI and about release signing belonging only to an old phase. | Updated the fuzz schedule text, gitleaks text, and release workflow description. |
| README scope | The project status table stopped at Phase 8 and did not link the maintenance report. | Added Phase 9 to Phase 13 status rows and linked this report. |
| Generated build artifacts | Ignored `watchman`, `dist/`, and `build/` outputs were present in the workspace. Python cache files were created by syntax checks. | Removed them with `make clean` and removed `__pycache__` folders. Verified the root has no remaining build output. |
| Changelog | The maintenance fixes were not recorded. | Added maintenance entries under `Unreleased`. |

## Inspected with no change needed

- **Directory structure.** Source packages are under `internal/` and
  `cmd/`; configuration presets are under `configs/`; docs are under `docs/`;
  examples are under `examples/`; deployment assets are under `deploy/`;
  validation scripts are under `scripts/`. Historical phase reports and plans
  were kept as records.
- **Examples.** `examples/demo` passed end to end. Python examples passed
  syntax checks. `examples/browserless` has `.env.example`, `.gitignore`,
  `package.json`, `package-lock.json`, and `index.mjs`; Node syntax and env-file
  checks passed. `npm ci` was not run because it downloads the Playwright
  dependency.
- **Configuration examples.** All presets, the demo config, the quick-start
  config, and the Docker example config passed `watchman check`.
- **License and attribution.** `LICENSE` and `NOTICE` are present and unchanged.
  Apache-2.0 headers pass `make source-header-check`, including the self-test.
  `examples/browserless/package.json` declares Apache-2.0.
- **GitHub issue and PR configuration.** Issue forms and workflow YAML files
  parse as valid YAML. The issue templates, `config.yml`, pull request template,
  and `CODEOWNERS` are present. No labels, emails, or response commitments were
  invented.
- **Workflow pins.** Every third-party `uses:` pin in `.github/workflows/`
  matches the pin table in `docs/ci-security.md`.
- **Test organization.** Go tests remain colocated with their packages, with
  integration tests under `internal/integration` and fuzz tests in `*_test.go`.
  No reorganization was needed.
- **Development tooling.** Documented commands match the Makefile and CI. The
  Go toolchain is consistent across `go.mod`, `Makefile`, `Dockerfile`, and all
  workflows.
- **Deployment instructions.** Static deployment checks, rendered Kubernetes
  manifests, and Compose configuration validation passed. No live container or
  cluster runtime was available.
- **Dependency update process.** There is no Dependabot or Renovate config.
  `docs/ci-security.md` states that automated dependency bots are not configured.
  The repository relies on pinned tool versions, `go mod tidy`/`verify`, and
  `govulncheck`. `CONTRIBUTING.md` documents the manual dependency update steps.
  This remains a project-owner choice and was not changed.

## Link and reference review

- Checked all 77 Markdown files after the fixes.
- Relative links and heading anchors: 0 broken.
- Concrete backticked repository paths: 0 missing, except for known historical
  and upstream references:
  - `docs/phase6-plan.md`, `docs/phase7-gap-analysis.md`, and
    `docs/phase7-roadmap.md` name planned package paths and planned documents
    that were never implemented. They are plan records, not links.
  - `cmd/license-service/` is mentioned as intentionally excluded ELv2 content.
  - `docs/security/phase-8-pipelock-comparison.md` names files from the Pipelock
    reference project, not Watchman files.
  - Some backticked Go identifiers, such as
    `internal/decision.EnforcementAdapter` and
    `internal/protocol.ValidateRequest`, are symbol references, not paths.
- Historical Phase 9.3 and Phase 6F reports keep older target counts as
  historical results. The current schedule is 32 targets and is consistent across
  `Makefile`, CI, the nightly workflow, and `docs/fuzzing.md`.

## Checks run

| Check | Result |
|---|---|
| `make check-toolchain` | Pass; Go 1.26.0 language version and Go 1.26.12 toolchain match across `go.mod`, `Makefile`, `Dockerfile`, and workflows. |
| `make source-header-check` | Pass; source-header and self-test checks OK. |
| `make tidy-check` | Pass. |
| `make fmt-check` | Pass; `gofmt` clean. |
| `make vet` | Pass. |
| `make check-deploy` | Pass; deployment security static checks OK. |
| `make check-drift` | Pass; configuration and egress drift checks OK. |
| `git diff --check` | Pass; no whitespace errors. |
| YAML parse of workflows and issue templates | Pass for all 7 files. |
| Fuzz schedule consistency | Pass; 32/32 targets match the Go fuzz functions in `Makefile`, `ci.yml`, `fuzz-scheduled.yml`, and `docs/fuzzing.md`. |
| Example syntax checks | Pass; Python, Node, and shell syntax checks OK. |
| Example configuration checks | Pass for all 7 presets plus demo, quick-start, and Docker example. |
| MCP demonstration | Pass; all 5 cases matched expectations; evidence verified VALID 11/11. |
| Eight newly scheduled fuzz targets | Pass for 1 second each. |
| `docker compose config -q` | Pass. |
| `kubectl kustomize deploy/kubernetes` | Pass; rendered manifests are valid YAML. |
| Secret and local-path scan | No live credentials or private key blocks found. Token-like matches are synthetic test/documentation fixtures. Only container or synthetic test paths matched absolute-path patterns. |
| `gitleaks` | Not run locally because the binary is not installed. It is configured in CI with narrow allowlists. |
| Docker/Kubernetes runtime | Not run; no Docker daemon or live cluster was available. |
| GitHub-hosted workflows | Not run locally. Workflow YAML was parsed and checked against documentation. |

## Remaining observations

1. **Automated dependency updates are not configured.** The project uses a
   manual process plus CI vulnerability and module checks. Adding Dependabot or
   Renovate is an owner decision.
2. **Historical reports remain historical.** Local links and user paths were
   cleaned, but old phase reports still record old test counts, old blockers, and
   planned features. They were not rewritten.
3. **Release blockers remain open.** The release candidate report still records
   container, cluster, signing, owner sign-off, and working-tree blockers. This
   maintenance review did not resolve release readiness.
4. **Runtime and hosted validation gaps remain.** Docker, Kubernetes, Windows
   runtime, macOS runtime, remote evidence sinks, and GitHub-hosted release
   signing were not exercised in this environment.
5. **Local tool directories remain.** `.freebuff/` and `.cloud-attachments/` are
   workspace tool directories, not project files. They were left untouched.

## Files changed in this maintenance pass

- `.github/workflows/ci.yml`
- `.github/workflows/fuzz-scheduled.yml`
- `.gitleaks.toml`
- `Makefile`
- `CHANGELOG.md`
- `README.md`
- `CONTRIBUTING.md`
- `docs/artifact-verification.md`
- `docs/ci-security.md`
- `docs/fuzzing.md`
- `docs/phase7-gap-analysis.md`
- `docs/release-candidate-report.md`
- `docs/security-testing.md`
- `docs/security-review/README.md`
- `docs/maintenance-report.md` (new)

Generated `watchman`, `dist/`, `build/`, and Python cache outputs were removed.
