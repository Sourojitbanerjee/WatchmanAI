# Changelog

All notable changes to Watchman are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Version numbers follow [Semantic Versioning](https://semver.org/).
Release tags use the form `vMAJOR.MINOR.PATCH`.

## [Unreleased]

### Added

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

- Broken local `file://` links in the Phase 7 gap analysis now use repository-relative paths.
- Local machine paths in historical security and release reports were replaced with neutral descriptions.
- F9.3-01: `response_scanning.exempt_domains` bypassed immutable core prompt-injection patterns.

## Release notes process

- Add entries under `Unreleased` as changes merge.
- For a release, rename `Unreleased` to the release version and date, then start a new `Unreleased` section.
- Release notes must call out security fixes, breaking changes, platform changes, and known limitations.
- Do not publish a release until the project-owner sign-off and release workflow checks complete.
