# Changelog

All notable changes to Watchman are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Version numbers follow [Semantic Versioning](https://semver.org/).
Release tags use the form `vMAJOR.MINOR.PATCH`.

## [Unreleased]

### Added

- Phase 9 security audit, remediation, adversarial validation, and closure reports.
- Phase 10 release-engineering tooling: consistent Go toolchain pinning, cross-platform build target, reproducible-build checks for all supported targets, and release verification metadata checks.
- Release artifact metadata: `watchman_<VERSION>_release-manifest.json`, `watchman_<VERSION>_dependencies.txt`, and container Buildx metadata in the release workflow.
- Platform support and versioning documentation.

### Changed

- MCP HTTP listener hardening, evidence fail-closed default, and MCP scanning defaults (Phase 9.2).
- Response scanning exemptions no longer skip immutable core prompt-injection rules (Phase 9.3).
- The module now records the supported Go toolchain with a `toolchain` directive.
- Release artifacts require full 40-character commit identifiers and include verified build metadata.

### Fixed

- F9.3-01: `response_scanning.exempt_domains` bypassed immutable core prompt-injection patterns.

## Release notes process

- Add entries under `Unreleased` as changes merge.
- For a release, rename `Unreleased` to the release version and date, then start a new `Unreleased` section.
- Release notes must call out security fixes, breaking changes, platform changes, and known limitations.
- Do not publish a release until the project-owner sign-off and release workflow checks complete.
