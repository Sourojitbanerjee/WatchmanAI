# Documentation Validation Report

- Date: 2026-12-22.
- Scope: `README.md`, `docs/`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, and documentation references to configuration, deployment, scripts, and workflows.
- Method: repository documentation review, CLI help and command checks, configuration validation, YAML parsing, workflow and link checks, and targeted implementation checks.
- Result: inaccurate claims were corrected and the current documentation set is consistent. No independent security audit was performed.

## Summary of corrections

| File | Finding | Correction |
|---|---|---|
| `README.md` | The license section used derivative positioning language. | Described Watchman as an independently developed security boundary for AI agents and kept attribution notices in `NOTICE`. Added the documentation validation report link and updated the Phase 13 status row. |
| `docs/architecture.md` | The page contained reference-snapshot and derivative language, a local archive path, and an outdated phase list. | Replaced the opening and reference section with an independent scope and licensing statement. Removed the local path. Updated the phase list through Phase 13. Simplified the toolchain statement to match `go.mod`. |
| `docs/security-model.md` | The title and introduction described only Phases 1–6, and the section numbers repeated `8`. | Updated the title and scope introduction for the current document. Renumbered the Phase 6, Phase 7A–7C, and Phase 9.2 sections as 8, 9, and 10. |
| `docs/security/phase-8-security-review.md` | The title called the document an independent review, while its body states it is a self-review. | Changed the title to "Security Self-Review". |
| `docs/security/phase-8.8-redteam-report.md` | The title and headings called the project-authored report independent. | Retitled it as a red-team report, changed independence wording to project-internal, and added a scope note linking current limitations and the review readiness package. |
| `docs/security/phase-8.10-assessment-report.md` | The title and verification heading called the project-authored assessment independent. | Removed "Independent" from the title and heading and added the same scope note. |
| `docs/known-limitations.md` | The introduction still described the page as part of the historical Stage 6F record. | Changed it to describe the current known limitations page. |
| `docs/threat-model.md` | The introduction still described the page as the Stage 6F review. | Changed it to describe the current threat model. |
| `docs/operations.md` | The Compose upgrade steps used `docker compose pull`, but the default Compose image is built locally and the release workflow does not push a registry image. | Changed the default upgrade to `docker compose build` and documented `docker compose pull` only when `WATCHMAN_IMAGE` points to a registry image. |
| `docs/platform-support.md` | The release-artifact Make target was shown without its required `VERSION` input. | Updated the example to `VERSION=<semver> make release-artifacts`. |
| `docs/ci-security.md` | The workflow display name used different capitalization from the workflow file. | Matched the display name "Continuous Security Assurance" to `.github/workflows/security-continuous.yml`. |
| `docs/security-control-mapping.md` | The document used a fixed Go test file count. | Replaced the fixed count with a reference to the Go test files under `internal/`. |
| `docs/security-review/README.md` | The test file count was one behind the repository. | Updated the count from 177 to 178 for `internal/` and `cmd/`. |
| `CHANGELOG.md` | The review corrections were not recorded. | Added an entry under `Unreleased`. |

## Verification performed

### Commands and CLI

- `./watchman --help` lists 24 top-level commands, including `completion` and `help`.
- Every command in the README command table resolves to a working command or subcommand with `--help` exiting 0.
- All commands in `docs/cli.md` resolve with `--help`.
- The 111 flag tokens in `docs/cli.md` were checked against all Watchman help output. The only unmatched tokens are:
  - `--dir` and `--public-key`, which appear in a sentence that says those flags do not exist.
  - `--stdio`, which belongs to the example MCP server command, not to `watchman mcp proxy`.
- `watchman presets` matches the preset table in `docs/configuration.md`.
- `watchman generate config --preset balanced -o <tmp>/balanced.yaml` succeeded.
- `watchman check --config <tmp>/balanced.yaml` succeeded.
- `watchman test --config <tmp>/balanced.yaml --fail-on-gap` passed 12 of 12 vectors.
- The documented `VERSION=0.0.1-dev ALLOW_DIRTY=1 SBOM=0 make release-artifacts` test build succeeded and produced archives for all five supported platforms in a temporary output directory.

### Configuration and examples

- All seven files in `configs/` passed `watchman check`.
- `examples/quickstart/watchman.yaml`, `examples/demo/watchman.yaml`, and `deploy/docker/watchman.yaml.example` passed `watchman check`.
- All 15 fenced YAML blocks in Markdown documentation parsed as valid YAML.
- Four standalone configuration blocks passed `watchman check`: `README.md:444`, `docs/mcp-security-intelligence.md:54`, `docs/remote-evidence.md:72`, and `docs/configuration.md:390`.

### Files, links, and workflows

- 79 Markdown files and 189 local links were checked after the report was added. No broken file links or missing heading anchors remain.
- All four workflow names in `.github/workflows/` match the documented names: CI, Scheduled fuzzing, Continuous Security Assurance, and Release build.
- The workflow and issue-form YAML files parsed without errors.
- `docker compose config -q` passed.
- `kubectl kustomize deploy/kubernetes` passed.
- `go build -trimpath -o <tmp>/watchman ./cmd/watchman` succeeded, and the resulting binary ran `watchman version`.

### Security and platform claim spot checks

- WebSocket cross-message inspection matches the implementation: `internal/proxy/websocket.go` creates `httpstream.RollingWindow` instances for both client and upstream text pumps.
- The documented default `evidence.fail_policy: fail_closed` matches `internal/config/defaults.go` and its tests.
- The default enabled state for MCP input and tool scanning and the main security defaults match `internal/config/defaults.go`.
- The security-model, threat-model, known-limitations, operations, platform-support, and security-review documents state the same architectural boundaries, including direct subprocess sockets, opaque non-MITM `CONNECT`, evidence retention, hosting responsibilities, and platform-specific isolation.
- The README and architecture page no longer use derivative positioning. Required third-party attribution remains in `NOTICE`; historical phase records were not rewritten.

## Historical records and remaining observations

- Phase reports keep their recorded test counts, findings, and older limitations. Scope notes now state that the Phase 8.8 and Phase 8.10 reports are project-authored internal assessments, not external audits.
- The Phase 8.8 report records a WebSocket limitation from that review. Current code includes the bounded rolling window for WebSocket text frames; the report note and current limitations page cover this difference.
- No release tag exists, no registry image is published by the release workflow, and no independent external security audit has been performed.
- Docker, Kubernetes, and GitHub-hosted workflow runtime behavior remain unexecuted in this local environment. Docker Compose and Kubernetes configuration were checked statically only.

## Not performed

- No full Go test suite rerun was made in this documentation-only pass; repository tests, fuzzing, and phase reports remain the source for code-level validation.
- No live proxy session, remote evidence sink, container runtime, Kubernetes cluster, Windows runtime, macOS runtime, or GitHub-hosted release workflow was executed.
- No system-wide install command such as copying to `/usr/local/bin` was run.
- No code, configuration, or deployment behavior was changed to make documentation pass.

## Files changed in this review

- `README.md`
- `CHANGELOG.md`
- `docs/architecture.md`
- `docs/ci-security.md`
- `docs/documentation-validation-report.md` (new)
- `docs/known-limitations.md`
- `docs/operations.md`
- `docs/platform-support.md`
- `docs/security-control-mapping.md`
- `docs/security-model.md`
- `docs/security-review/README.md`
- `docs/security/phase-8-security-review.md`
- `docs/security/phase-8.8-redteam-report.md`
- `docs/security/phase-8.10-assessment-report.md`
- `docs/threat-model.md`
