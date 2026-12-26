# CI security model

Watchman uses four GitHub Actions workflows. CI, scheduled fuzzing, and
continuous security assurance use read-only repository permissions. The release
workflow uses narrow write permissions only in its build and optional draft
release jobs.

## Workflows

| Workflow | File | Triggers | Purpose |
|----------|------|----------|---------|
| CI | `.github/workflows/ci.yml` | `pull_request`, push to `main`, manual | Validation, tests, race, fuzz smoke, cross-builds, deployment checks, scanners, container smoke |
| Scheduled fuzzing | `.github/workflows/fuzz-scheduled.yml` | daily 03:00 UTC, manual | One 180 s run per fuzz target |
| Continuous Security Assurance | `.github/workflows/security-continuous.yml` | daily 04:00 UTC, manual | Module integrity, govulncheck, Phase 8 security regressions, and deployment/configuration drift checks |
| Release build | `.github/workflows/release.yml` | semver tag push, manual with an existing tag | Reproducible artifacts, SBOMs, provenance, keyless signatures. No registry push, no tag creation, no automatic release |

All four use `concurrency` groups. CI cancels superseded runs; the fuzz,
continuous assurance, and release groups do not cancel in-progress runs.

## Permissions

- Workflow default: `contents: read` only.
- The CI dependency/secret scan job adds `pull-requests: read` so gitleaks can
  read PR metadata.
- The release build and container jobs add `id-token: write` and
  `attestations: write`. The optional manual draft-release job adds
  `contents: write`. No workflow creates a tag, pushes an image, or publishes a
  package.
- No job uses `pull_request_target`.
- Fork pull requests get no repository secrets. The workflows do not reference
  `secrets.*` except the automatic `GITHUB_TOKEN` for gitleaks and the optional
  manual draft release.

`actions/checkout` runs with `persist-credentials: false`, so the token is not
left in `.git/config` for later steps.

## Pinned actions

Every third-party action is pinned to an immutable commit SHA. Versions below
match the pinned commits.

| Action | Pin | Upstream version |
|--------|-----|------------------|
| `actions/checkout` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | v7.0.1 |
| `actions/setup-go` | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` | v7.1.0 |
| `actions/upload-artifact` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | v7.0.2 |
| `actions/download-artifact` | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | v8.0.2 |
| `actions/attest-build-provenance` | `4d101475d8b20a2381f78447822ac1eab6504dd8` | v4.2.2 |
| `sigstore/cosign-installer` | `881c63bd87e38389154debd8331404ce7ca8a3ab` | v4.1.4 |
| `docker/setup-buildx-action` | `f87e5991a6d7451dcb8d9637bfbc97413f497069` | v4.4.1 |
| `docker/setup-qemu-action` | `99012661954931238ded8c8b007157a8430204e1` | v4.4.0 |
| `gitleaks/gitleaks-action` | `ff98106e4c7b2bc287b24eaf42907196329070c7` | v2.3.9 |

Tool binaries are pinned by module version instead of an action:
`govulncheck v1.9.0`, `staticcheck v0.8.2`, `kubeconform v0.8.0`,
`actionlint v1.7.12`, `cyclonedx-gomod v1.12.0`, `syft v1.57.0`. Staticcheck is
installed once in the CI `validate` job with the official Go command
(`go install honnef.co/go/tools/cmd/staticcheck@v0.8.2`) and runs with
`make staticcheck`. The release workflow installs it once in its source
validation job. `scripts/release-build.sh` installs `cyclonedx-gomod` with
`go install -trimpath` so the tool hash in SBOM provenance is reproducible.

CI `Validate` runs the complete release artifact reproducibility check
(`make verify-repro`) and the strict release-verifier negative tests
(`make verify-release-test`). `make security-assurance` also includes the
release-verifier negative tests, `go vet`, and the race suite.

The release workflow grants `id-token: write` and `attestations: write` only to
the build jobs, and `contents: write` only to the manual draft-release job. A
normal CI run never receives these.

To update a pin: review the upstream release, take the tag's commit SHA from the
GitHub API (`/repos/<owner>/<repo>/commits/<tag>`), replace the SHA, update this
table, and run the workflows.

## Toolchain

CI uses Go `1.26.12`, the same patch as the Docker builder. The value lives in
the workflow `env.GO_VERSION`, `go.mod` `toolchain go1.26.12`, `Makefile`
`GO_TOOLCHAIN`, and `Dockerfile` `GO_IMAGE`; `scripts/check-toolchain-consistency.sh`
checks them on every run. `go.mod` keeps `go 1.26.0` as the minimum language
version because the current `golang.org/x/net` release declares it; the exact
patch is pinned by the `toolchain` directive and build scripts.

## Untrusted pull requests

- All validation jobs run PR code with a read-only token and no secrets.
- The container job is skipped for fork PRs. It builds and runs the image, which
  executes Dockerfile `RUN` steps on the runner; keeping it off forks avoids
  giving untrusted code that execution context.
- Fuzz smoke and tests still execute PR code by design. They have no access to
  secrets, no write token, and no deploy credentials.
- Artifacts are limited to fuzz failure corpora, retained 14 days, and contain
  only input files written by the fuzz target.

## Cache and supply chain

- `setup-go` caches the module cache keyed by `go.sum`. A poisoned cache can
  affect build speed, but every dependency is still checked against `go.sum`,
  and no artifacts are signed or published in this stage.
- Dockerfile base images are pinned by multi-architecture index digest, and the
  Kubernetes init container `busybox` is pinned by digest (see
  `docs/deployment-docker.md`).
- No action uploads source code to a third-party service. gitleaks runs inside
  the runner.

## Scanners

- **staticcheck** (`v0.8.2`): Go static analysis alongside `go vet`. Any
  warning fails CI. Warnings are fixed, not suppressed.
- **govulncheck** (`v1.9.0`): reachable-vulnerability scan of the module graph
  and standard library. A failure blocks CI. Findings are real call paths, but
  reachability analysis can still miss risky code that is only called through
  reflection or generated code. `github.com/gobwas/ws` is pinned to `v1.6.0`
  (or later) to address GO-2026-7150 in `wsflate`; Watchman imports `ws` and
  `wsutil`.
- **gitleaks** (`v2.3.9`, default rules plus `.gitleaks.toml`): exact
  allowlists for synthetic DLP/redaction/content-entropy test fixtures and the
  public RFC 6455 WebSocket sample nonce. No path allowlists. A finding must be
  fixed or explicitly, narrowly allowlisted with a reason.
- No overlapping scanners are added. Dependabot or CodeQL can be enabled in
  repository settings; they are not configured here.

## Required repository settings (manual)

1. Protect `main`: require the CI workflow checks, require a pull request, and
   block force pushes.
2. Allow GitHub Actions to run from the repository only.
3. Enable secret scanning and push protection for the repository.
4. Enable private vulnerability reporting. This is required for the route in
   [`SECURITY.md`](../SECURITY.md).
5. If the organisation uses gitleaks-action, set `GITLEAKS_LICENSE` as an
   organisation secret. Personal and public repositories do not need it.
6. Keep the default workflow token read-only (Settings → Actions → General).

## Known limitations

- Local runs cannot execute GitHub-hosted runner steps. Validate workflows with
  `actionlint` and run the same scripts locally where possible.
- The container smoke test needs a Docker daemon; scheduled fuzz jobs do not.
- No cluster is provisioned by CI, so Kubernetes manifests are schema-validated
  and statically checked, not deployed.
- Windows and macOS are compiled, not run.
