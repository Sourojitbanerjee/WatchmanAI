# Stage 20: Repository Integrity and GitHub Governance Report

- Date: 2026-12-26.
- Repository: `Sourojitbanerjee/WatchmanAI`.
- Audited revision: `0bd24d1827aee0be5fccc64da41748df40ab0420` (`main`, tracking `origin/main`; worktree was clean before Stage 19 edits).
- Scope: Stage 20 Parts A through E: Git audit, secret scanning, repository governance, source quality, and final source revision checks.
- Result: the local audit and checks passed. No commit, push, history rewrite, or remote setting change was performed. Owner actions remain open in section 8.

## 1. Part A: Git audit

### 1.1 Initial working tree

| Check | Result |
|---|---|
| `git status --short --branch` | `## main...origin/main`; `M docs/platform-support.md`; `?? docs/phase19-platform-validation-report.md` |
| `git diff --cached` | Empty |
| `git diff --stat` | `docs/platform-support.md`: 48 insertions, 23 deletions |
| Untracked files | Only `docs/phase19-platform-validation-report.md` |
| Ignored paths | `.cloud-attachments/`, `.freebuff/`, `website/dist/`, `website/node_modules/`, `website/tsconfig.app.tsbuildinfo`, `website/tsconfig.node.tsbuildinfo` |
| Local/remote tags | None (`git tag -l` and `git ls-remote --tags origin` were empty) |
| Branch history | HEAD `0bd24d1` (`mod:`); 28 commits in HEAD history, 27 non-merge commits; remote `origin/main` matches HEAD |

### 1.2 Review of existing uncommitted changes

| Path | State | Review |
|---|---|---|
| `docs/platform-support.md` | Modified | Reviewed all 48 insertions and 23 deletions. Changes record Stage 19 runtime status for each target, link [phase19-platform-validation-report.md](phase19-platform-validation-report.md), correct macOS static-linking wording, clarify Seatbelt network-deny scope, and correct Windows `LockFileEx` wording and unexecuted runtime risks. No production source changed. No credentials or temporary content found. Include in the Stage 19 commit. |
| `docs/phase19-platform-validation-report.md` | Untracked | New Stage 19 evidence report. Reviewed all sections: scope, environment, build validation, runtime validation, Windows source review, macOS/Linux results, support-claims comparison, and follow-up work. Stage 20 made two cleanup edits: replaced the local absolute host path in the command block with `/path/to/WatchmanAI  # repository root`, and noted that `/tmp/phase19` paths were temporary and were removed after validation. Evidence and conclusions were not changed. Include in the Stage 19 commit. |

### 1.3 Ignored files and build artifacts

| Path | Ignore source | Size / contents | Assessment |
|---|---|---:|---|
| `.cloud-attachments/` | `.cloud-attachments/.gitignore` contains `*` | 44 KB; local attachment cache (one PNG and `.gitignore`) | Local workspace cache; untracked and ignored. Leave untouched and do not commit. |
| `.freebuff/` | `.freebuff/.gitignore` ignores `/project-id` and `/.gitignore` | 8 KB; local tool metadata | Local workspace metadata; untracked and ignored. Leave untouched and do not commit. |
| `website/node_modules/` | `website/.gitignore` line 1 (`node_modules/`) | 181 MB | Local dependency tree; ignored. |
| `website/dist/` | `website/.gitignore` line 2 (`dist/`) | 864 KB | Local generated website build output; ignored. Gitleaks found one CSS class hash here (section 2). Not in Git history and not in the change set. |
| `website/tsconfig.*.tsbuildinfo` | `website/.gitignore` line 5 (`*.tsbuildinfo`) | Build metadata | Local TypeScript build metadata; ignored. |

No temporary reports, generated binaries, archives, PDFs, keys, certificates, or build outputs are tracked. A `file(1)` scan of all 604 tracked files found no ELF, Mach-O, PE, WebAssembly, archive, or other binary executable. The largest tracked file is a 54,662-byte Markdown report (`docs/security-review/README.md`).

### 1.4 History and remote state notes

- The repository is public and has no local or remote release tags.
- The HEAD commit message `mod:` is uninformative. No history rewrite was performed; changing it requires explicit owner authorization and is not recommended for a public repository without a strong reason.
- No credentials were found in the worktree or in the 27 commits scanned by Gitleaks (section 2).

## 2. Part B: Secret scanning

### 2.1 Tool and commands

- Gitleaks was installed from the current module (`go install github.com/zricethezav/gitleaks/v8@latest`) into a temporary directory; the built binary reports `version is set by build process`.
- Configuration: `.gitleaks.toml` extends the default rules.
- Scans performed:
  - Repository history: `gitleaks git . --config .gitleaks.toml`.
  - Full working directory: `gitleaks dir . --config .gitleaks.toml`.
  - Current tracked plus untracked non-ignored files copied to a temporary tree and scanned with `gitleaks dir <temp-tree> --config .gitleaks.toml`.
  - A default-rules-only config with no allowlists was also run to inspect what the existing allowlists hid.

### 2.2 Findings before the Stage 20 fix

The initial directory scan reported 8 findings and the Git history scan reported 7 findings. The default-rules-only scan reported 13 findings and exposed one finding that the old whole-file path allowlist hid.

| File and line | Rule | Finding and investigation |
|---|---|---|
| `internal/mcp/phase7c_test.go:52`; `internal/scanner/phase7a_bench_test.go:12`; `internal/scanner/phase7a_test.go:17` | `generic-api-key` | The same synthetic 32-character content-entropy test fixture, already covered by an existing exact allowlist. Synthetic test data. |
| `internal/scanner/phase7b_test.go:14` | `generic-api-key` | The second synthetic content-entropy fixture, already covered by an exact allowlist. Synthetic test data. |
| `internal/scanner/dlp_test.go:278` | `generic-api-key` | Synthetic DLP fixture (`APP_SECRET_TOKEN=...`) used by scanner tests. It was previously hidden by the whole-file allowlist for this test file. Synthetic test data, but the path allowlist was too broad. |
| `internal/integration/phase11_2_e2e_test.go:42` | `generic-api-key` | Synthetic redaction fixture named `phase112RedactSecret` with an `E2E_SECRET_...` value used by the Phase 11.2 test. Synthetic test data. |
| `internal/integration/phase11_2_e2e_test.go:482` | `generic-api-key` | The test assignment `secret := phase112RedactSecret` caused the rule to capture the synthetic fixture identifier. Not a credential. |
| `internal/protocol/httpguard_test.go:150,173,229`; `internal/proxy/phase8_4_test.go:519,520` | `generic-api-key` | The standard RFC 6455 WebSocket sample `Sec-WebSocket-Key` nonce in protocol tests. Public protocol test vector, not a secret. |
| `website/dist/assets/index-BWB4dg5c.js:234` | `generic-api-key` | `_outcomeKey_5m4wm_563` is a generated CSS module class hash in ignored `website/dist`. Not in Git history or tracked files. It was not allowlisted. |

No findings appeared in CI workflows, configuration examples, documentation, or tracked build artifacts. No real secret was found in history or the current source.

### 2.3 Allowlist change and verification

`.gitleaks.toml` was tightened:

- Removed the whole-file path allowlist for `internal/scanner/dlp_test.go`.
- Kept exact allowlist regexes for the synthetic content-entropy fixture values.
- Added exact allowlist regexes for the synthetic DLP fixture value, the synthetic Phase 11.2 redaction fixture value and fixture identifier, and the public RFC 6455 sample nonce.
- Added no path allowlists, no entropy exclusions, and no allowlist for `website/dist`.

Verification after the change:

- `gitleaks git . --config .gitleaks.toml --exit-code 1`: exit 0, no leaks found (27 commits scanned).
- Gitleaks scan of the tracked plus untracked non-ignored source tree: exit 0, 0 findings.
- Full directory scan: 1 finding only, the ignored `website/dist` CSS hash described above.

`docs/ci-security.md` was updated to describe the exact allowlists and the removal of path allowlists.

## 3. Part C: Repository governance

### 3.1 Local governance files

| File | Audit result |
|---|---|
| `.github/CODEOWNERS` | Present at a GitHub-recognized path. Rule `* @Sourojitbanerjee` is valid and requests owner review. It is not enforced while `main` has no branch protection or ruleset. |
| `SECURITY.md` | Present and detailed: scope, private reporting route, reporting content, severity, triage, coordinated disclosure, public advisories, supported versions, and safe-reporting checklist. It correctly warns that the owner must enable private vulnerability reporting. Verified disabled below. |
| `CONTRIBUTING.md` | Present: setup, checks, contribution standards, security-sensitive contribution rules, and reporting guidance. Optional tools and check commands match the repository Makefile. |
| Issue templates | `.github/ISSUE_TEMPLATE/bug_report.yml`, `feature_request.yml`, and `config.yml` are present. The config contact link points to the private advisory URL; its fallback text is important while private reporting is disabled. The forms require security-vulnerability and credential-removal confirmations. |
| Pull request template | Present: summary, security impact, tests run, and contributor checklist including SPDX headers, license boundaries, and secret/binaries checks. |
| `LICENSE`, `NOTICE`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md` | Present. `LICENSE` is Apache-2.0; `NOTICE` records the Pipelock attribution and Apache-2.0 boundary. `make source-header-check` passed. |
| GitHub Actions workflows | Four active workflows: `ci.yml`, `fuzz-scheduled.yml`, `security-continuous.yml`, and `release.yml`. `actionlint` v1.7.12 passed with no findings. |

### 3.2 GitHub Actions permissions and pinning

| Workflow | Permissions and controls |
|---|---|
| `ci.yml` | Top-level `contents: read`. The `security` job adds `pull-requests: read` for Gitleaks. `actions/checkout` uses `persist-credentials: false`. Container job is skipped for fork pull requests. No `pull_request_target`. Actions are pinned to full commit SHAs with version comments. |
| `fuzz-scheduled.yml` | Top-level `contents: read`; pinned SHAs; failure-only artifact upload; no write permission. |
| `security-continuous.yml` | Top-level `contents: read`; pinned SHAs; `govulncheck` pinned by module version; deployment/source/header/drift checks use repository scripts. |
| `release.yml` | Top-level `contents: read`. Source validation is read-only. Build and container jobs receive only `id-token: write` and `attestations: write`. The manual draft-release job is the only job with `contents: write`, runs only for `workflow_dispatch` with `create_draft_release == true`, and never runs for a tag push. Checkout uses `persist-credentials: false`; no job creates tags, pushes images, or publishes a release automatically. Tag and commit equality are validated. |

### 3.3 Read-only GitHub verification (2026-12-26)

These checks used unauthenticated GitHub API and HTML GET requests only. `gh` is not installed and no GitHub token was available. No remote settings were changed and no advisory was submitted.

| Check | Result |
|---|---|
| `GET /repos/Sourojitbanerjee/WatchmanAI` | HTTP 200; `private: false`, `visibility: public`, `default_branch: main`, `has_issues: true`, `has_discussions: false`, `archived: false`, `web_commit_signoff_required: false`; `security_and_analysis` was not returned publicly. |
| `GET /repos/.../branches/main` | HTTP 200; `protected: false`; `protection.enabled: false`; required status checks enforcement is `off`. |
| `GET /repos/.../branches/main/protection` | HTTP 401; requires authentication. Detailed branch-protection rules cannot be read without owner authentication, but `protected: false` already confirms no protection is active. |
| `GET /repos/.../rulesets` | HTTP 200; `[]` (no repository rulesets). |
| `GET /repos/.../tags` and `git ls-remote --tags origin` | No tags exist locally or remotely. |
| `GET /repos/.../private-vulnerability-reporting` | HTTP 200; `{"enabled":false}`. Private vulnerability reporting is not enabled. |
| `GET /security/advisories/new` | Anonymous GET redirects to GitHub sign-in. This is not proof of enablement; the API confirms it is disabled. |
| `GET /repos/.../actions/permissions` | HTTP 401; requires authentication. Repository Actions default token permissions and allowed-actions settings could not be verified. |
| `GET /repos/.../actions/workflows` | HTTP 200; `total_count: 4`; CI, Scheduled fuzzing, Release build, and Continuous Security Assurance are all active. |

The repository Security page contains generic security-policy wording, but that is not proof that reporting is configured. The API result and `SECURITY.md` agree: private vulnerability reporting is disabled. Secret scanning, push protection, Dependabot/code scanning, detailed Actions permissions, and authenticated remote settings were not verified and must not be assumed configured.

### 3.4 Recommended owner governance actions

1. Enable **Private vulnerability reporting** in repository settings and test the report button and advisory link. Then update `SECURITY.md` to remove the owner-action warning once verified.
2. Protect `main` with a branch protection rule or ruleset:
   - Require pull requests before merging.
   - Require review from Code Owners (`.github/CODEOWNERS`).
   - Require the CI checks (`Validate`, `Test`, `Fuzz smoke`, `Build ...`, `Deployment configuration`, `Dependency and secret scan`, `Container build and smoke`) or the appropriate required subset.
   - Dismiss stale approvals, require conversation resolution, require linear history, block force pushes, and block branch deletion.
   - Restrict who can push to the owner/maintainers.
3. Add a tag ruleset for release tags such as `v*.*.*` that restricts tag creation, update, and deletion to authorized maintainers. The release workflow validates tag-to-commit equality, but repository rules must protect tag creation.
4. Keep GitHub Actions restricted to trusted sources: set the default `GITHUB_TOKEN` permissions to read-only, restrict allowed actions as appropriate, and confirm fork pull request behavior. The workflow YAML already applies least privilege, but repository settings were not verifiable without authentication.
5. Enable secret scanning and push protection for the repository, and decide whether to enable Dependabot alerts/updates or code scanning.
6. Authenticate as repository owner and verify all remote security settings, rulesets, and Actions permissions. Do not treat repository documentation as proof that these settings are enabled.

## 4. Part D: Source quality review

### 4.1 Generated binaries, duplicate implementations, and dead code

- **No generated binaries committed:** all 604 tracked files are text/config/assets; `file(1)` found no executable binaries, archives, or WebAssembly artifacts. Local ignored build outputs remain under `website/` and are not tracked.
- **No duplicate implementations found:** duplicate base filenames are platform-specific build-tag variants (for example `open_unix.go` / `open_windows.go` / `open_other.go`, `supervisor_*.go`) or per-package test files. `internal/process/supervisor_other_unix.go` is the intentional other-Unix build variant, not an abandoned experiment. No `old`, `copy`, `bak`, `tmp`, `scratch`, `draft`, `wip`, `experimental`, or `deprecated` implementation files were found.
- **No abandoned experimental markers:** searches for `TODO`, `FIXME`, `XXX`, `HACK`, `experimental`, `prototype`, `abandoned`, and `placeholder` found no abandoned production implementation or dead configuration. The placeholder Kubernetes image `watchman:0.0.0-dev` is a documented release placeholder, not dead configuration.
- **No dead configuration found:** all four workflows are active and referenced; `.gitleaks.toml` is used by the CI secret scan and local checks; Makefile targets and scripts passed validation; deployment configuration checks and drift checks passed.

### 4.2 Dependencies

- Five direct Go modules are all required by source imports (`go mod why`): `github.com/gobwas/ws` (MCP/WebSocket transport), `github.com/spf13/cobra` (CLI), `golang.org/x/net` (HTML inspection), `golang.org/x/text` (Unicode normalization), and `gopkg.in/yaml.v3` (configuration). Three indirect modules come from those dependencies. `go mod tidy -diff`, `go mod verify`, and `make tidy-check` passed.
- Website dependencies were checked against source references: `react`, `react-dom`, `motion`, `lucide-react`, and both IBM Plex font packages are used. `pnpm --dir website lint` passed (41 files, 0 warnings, 0 errors) and `pnpm --dir website typecheck` passed. The browserless example has one dependency (`playwright-core`), consistent with its example script.
- No unnecessary dependency change was made.

### 4.3 Documentation consistency fixes made in Stage 20

| File | Fix |
|---|---|
| `.gitleaks.toml` | Replaced the whole-file DLP test path allowlist with exact fixture-value allowlists; added exact synthetic fixture and RFC 6455 nonce allowlists. No broad exclusions. |
| `docs/ci-security.md` | Updated the Gitleaks description to match the exact allowlist policy and removed the path-allowlist wording. |
| `docs/known-limitations.md` | Corrected Windows locking wording: POSIX mode/ownership checks are no-ops, while `LockFileEx` is compiled but not runtime-validated. Added Windows Job Object/graceful-signal unvalidated status. Replaced stale tag-pinned/base-image claims with digest-pin facts and documented the `watchman:0.0.0-dev` deployment placeholder. Added Phase 17 container/Kubernetes evidence and Stage 19 platform evidence references. |
| `docs/first-release-execution-plan.md` | Added a Stage 20 historical-snapshot audit note. Updated stale current-state claims for container/Kubernetes validation, Linux amd64 container gaps, base image digest pins, image status, platform limits, deployment limits, and the container scope checklist. Dated 2026-12-22 verification counts remain as the historical snapshot. |
| `docs/public-launch-materials.md` | Corrected the same stale platform, deployment, digest-pin, and container/Kubernetes validation claims in the release notes, installation, limitations, and verification-status sections. |
| `docs/launch-readiness-audit.md` | Added a historical-snapshot note linking the later Stage 17/19/20 reports so its 2026-12-22 findings are not read as current repository settings. The launch decision remains **NOT READY**; this audit does not approve a release. |
| `docs/phase19-platform-validation-report.md` | Removed the local absolute user path from the command example and noted that `/tmp/phase19` paths were temporary and removed. |

`docs/platform-support.md` was reviewed as part of the Stage 19 changes; no Stage 20 content change was needed beyond that revision.

### 4.4 Internal documentation references and remaining historical notes

- The relative-link checker scanned all Markdown files and found 0 broken local paths and 0 broken heading anchors after the report was added.
- Historical reports dated before Stage 17/19 (for example `docs/phase15-baseline-audit.md`, `docs/release-candidate-report.md`, and the dated `docs/security-review/README.md` package) still contain their original snapshot wording about tag-pinned images, no Docker/Kubernetes runtime, or unavailable tools. They were not rewritten; current claims are in [platform-support.md](platform-support.md), [known-limitations.md](known-limitations.md), and this report. The launch-readiness audit now carries a historical-snapshot note.
- `README.md` still ends its roadmap table at Phase 14.1 while later phase/stage reports exist. Its release status is still accurate (pre-release, no tag or published artifacts), but the owner may update the roadmap table or add a reports index before public launch.

## 5. Part E: Final source revision checks

Environment: macOS 27.3 arm64, Go `go1.26.12 darwin/arm64`, Staticcheck `2026.2.2` (`v0.8.2`), govulncheck `v1.9.0`, actionlint `v1.7.12`, Gitleaks installed from latest module at audit time, Node/pnpm available, `kubectl` installed, Docker CLI installed but daemon not running.

| Command | Result |
|---|---|
| `go test -count=1 ./...` | Passed: 63 packages `ok`; 1 package has no test files (`internal/cli/telemetry`). |
| `go test -race -count=1 ./...` | Passed: 63 packages `ok`. |
| `go vet ./...` | Passed with no diagnostics. |
| `make security-assurance` | Passed: toolchain consistency, source headers, test source headers, deployment security, security drift, `go vet`, and race tests all passed. |
| `staticcheck ./...` (v0.8.2) | Passed with no warnings. |
| `govulncheck ./...` (v1.9.0) | Passed: 0 reachable vulnerabilities in the code; 1 vulnerability in a required module is not called by this code. |
| `actionlint` (v1.7.12) | Passed with no workflow findings. |
| `gitleaks git . --config .gitleaks.toml --exit-code 1` | Passed: 0 findings in history (27 commits scanned). |
| Gitleaks tracked/untracked non-ignored source scan | Passed: 0 findings. |
| `gitleaks dir . --config .gitleaks.toml` | 1 finding: ignored `website/dist` CSS class hash; investigated as a false positive and not allowlisted. |
| `make fuzz-smoke` | Passed: all 32 targets completed 10-second runs; 32 PASS, 0 FAIL. |
| `pnpm --dir website lint` / `typecheck` | Passed: 0 warnings/errors across 41 files; TypeScript check passed. |
| `make fmt-check` | Passed (`gofmt: clean`). |
| `make tidy-check` / `go mod verify` | Passed; modules verified. |
| `git diff --check` | Passed with no whitespace errors. |
| Documentation checks | 0 broken relative links and 0 broken heading anchors; report additions checked. |

Not run or not verified:

- GitHub-hosted workflows and the `gitleaks-action` step were not executed from this environment; GitHub Actions permissions and run history could not be authenticated without a token.
- Docker daemon was unavailable, so container, Compose, and Kubernetes checks were not rerun in Stage 20. Stage 17 results remain the historical runtime evidence; `make security-assurance` passed its static deployment checks.
- Remote repository settings, branch protection details, tag rulesets, secret scanning/push protection, and Dependabot were not changed or authenticated; only the unauthenticated public API results in section 3.3 were verified.
- Platform runtime tests were not rerun in Stage 20; Stage 19 results are recorded in [phase19-platform-validation-report.md](phase19-platform-validation-report.md). Windows, macOS amd64, and native Linux amd64 runtime remain unverified as recorded there.

## 6. Proposed reviewed change set

No commit was made. The working tree contains the Stage 19 changes that were already uncommitted plus the Stage 20 fixes and this report.

### Proposed commit 1: Stage 19 documentation

Files:

- `docs/platform-support.md`
- `docs/phase19-platform-validation-report.md`

Suggested message:

```text
docs: record Stage 19 cross-platform validation

Update platform support claims and add the Stage 19 validation report. The report records native macOS arm64, native Linux arm64 VM, and Linux amd64 QEMU validation, plus compile-only targets and remaining runtime gaps.
```

### Proposed commit 2: Stage 20 repository governance

Files:

- `.gitleaks.toml`
- `docs/ci-security.md`
- `docs/first-release-execution-plan.md`
- `docs/known-limitations.md`
- `docs/public-launch-materials.md`
- `docs/launch-readiness-audit.md`
- `docs/phase20-repository-governance-report.md`

Suggested message:

```text
docs: complete Stage 20 repository governance audit

Record the Git audit, secret-scan investigation, governance checks, source-quality fixes, and verification results. Replace the Gitleaks path allowlist with exact fixture allowlists and correct current platform and deployment documentation.
```

### Exact review and Git commands

Run these commands from the repository root for review. Do not run the commit or push commands until the owner approves them.

```bash
git status --short --branch
git diff --check
git diff
git diff --no-index /dev/null docs/phase19-platform-validation-report.md
git diff --no-index /dev/null docs/phase20-repository-governance-report.md
git diff --stat

# Stage 19 commit (after owner review)
git add docs/platform-support.md docs/phase19-platform-validation-report.md
git diff --cached --stat
git diff --cached
git commit -m "docs: record Stage 19 cross-platform validation" \
  -m "Update platform support claims and add the Stage 19 validation report. The report records native macOS arm64, native Linux arm64 VM, and Linux amd64 QEMU validation, plus compile-only targets and remaining runtime gaps."

# Stage 20 commit (after owner review)
git add .gitleaks.toml docs/ci-security.md docs/first-release-execution-plan.md docs/known-limitations.md docs/public-launch-materials.md docs/launch-readiness-audit.md docs/phase20-repository-governance-report.md
git diff --cached --stat
git diff --cached
git commit -m "docs: complete Stage 20 repository governance audit" \
  -m "Record the Git audit, secret-scan investigation, governance checks, source-quality fixes, and verification results. Replace the Gitleaks path allowlist with exact fixture allowlists and correct current platform and deployment documentation."

# Push only after explicit owner authorization
git push origin main
```

## 7. Residual risks and follow-up

- Private vulnerability reporting is disabled. This blocks the reporting route described in `SECURITY.md` and the issue-template contact link.
- `main` is unprotected and has no rulesets. `CODEOWNERS` currently requests review only; it does not enforce it.
- No release tag or tag ruleset exists. Tag protection must be configured before the first release.
- GitHub Actions repository settings, secret scanning, push protection, and dependency automation were not verifiable without owner authentication.
- The Kubernetes deployment image remains `watchman:0.0.0-dev`; pin an approved release image digest before deployment claims.
- Launch readiness remains **NOT READY** until the owner records risk acceptance for R-01/R-02, freezes a reviewed commit, verifies the release signing path, and closes the remaining launch gates.
- No commit, push, history deletion, force-push, or remote setting change was made in Stage 20.
