# Contributing to Watchman

Watchman is an independent open-source project under the Apache License 2.0.
Contributions are welcome. The project is maintained on a best-effort basis.
There is no response-time guarantee, no fixed review deadline, and no promise
that every proposal will be accepted.

This guide explains how to set up the project, run tests, report bugs, propose
features, submit changes, and handle security-sensitive work.

By participating, you agree to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Do not report security vulnerabilities in public issues or pull requests. Follow
[SECURITY.md](SECURITY.md) instead.

## Before you start

- Search existing issues and pull requests before you open a new one.
- For a bug, use the bug report issue form.
- For a feature or design change, use the feature request issue form. For large
  changes, discuss the scope before you write code. This reduces wasted work.
- Small documentation fixes, such as typos or broken links, can go directly to a
  pull request.
- Do not include real credentials, private keys, production data, or live
  evidence in issues, pull requests, commits, or test data.

## Development setup

### Requirements

- Git.
- Go 1.26.12, which matches CI, the Makefile, `go.mod`, and the Docker builder.
  `go.mod` declares Go 1.26.0 as the minimum language version and pins
  `toolchain go1.26.12`. The Makefile sets `GOTOOLCHAIN=go1.26.12`.
- A POSIX-style shell for the repository scripts. Many commands also work on
  Windows, but some tests and permission checks are Unix-specific.
- Optional tools are needed only for some checks:
  - Staticcheck `v0.8.2` for `make staticcheck`.
  - `kubectl` for `make check-deploy`.
  - Docker for the container and Compose checks.
  - `kubeconform` and `actionlint` for CI-style validation.
  - `gitleaks` and `cosign` for security and release checks.
  - Python 3.9 or later and `curl` for the MCP demonstration.

None of the optional tools are needed to build the binary or run the Go tests.

### Get the source and build

```bash
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git
cd WatchmanAI

go version
make build
./watchman version
```

`make build` builds `./watchman` with the repository version metadata. You can
also run `go build -trimpath -o watchman ./cmd/watchman`.

### Try a local configuration

The quick start uses a supplied preset. It does not change your system settings
or install a service.

```bash
mkdir -p ~/.watchman
cp configs/balanced.yaml ~/.watchman/watchman.yaml

./watchman check --config ~/.watchman/watchman.yaml
./watchman test --config ~/.watchman/watchman.yaml
```

To start the runtime:

```bash
./watchman run --config ~/.watchman/watchman.yaml --forward --ws
```

The balanced preset listens on `127.0.0.1:8888`. Starting the proxy does not
intercept all host traffic. Configure each agent or tool to use the proxy.
See [Quick Start](docs/quick-start.md) and
[Configuration](docs/configuration.md).

### Run the local demonstration

The demonstration uses a local MCP fixture and synthetic secrets. It shows
allow, warn, block, signed evidence, and offline evidence verification.

```bash
make build
./examples/demo/run.sh
```

See [examples/demo/README.md](examples/demo/README.md) for requirements,
manual steps, and expected output.

## Run tests and checks

Run the checks that cover your change. The common local checks are:

```bash
make tidy-check
make source-header-check
make fmt-check
make vet
go test -count=1 ./...
go test -race -count=1 ./...
```

For a focused package:

```bash
go test -count=1 ./internal/proxy/...
go test -run TestName ./internal/scanner/...
go test -race -count=1 ./internal/enforce/...
```

Staticcheck is required in CI. Install the pinned version, then run it:

```bash
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
make staticcheck
```

Run fuzz smoke tests when you change a parser, decoder, verifier, or other
security-sensitive input path:

```bash
make fuzz-smoke
```

`make fuzz-smoke` runs 32 targets for 10 seconds each. To run one target:

```bash
go test ./internal/proxy -run '^$' -fuzz '^FuzzRedirectDestinationValidation$' -fuzztime=10s
```

Run the combined security checks when your change affects security controls,
configuration defaults, deployment assets, or the egress registry:

```bash
make security-assurance
```

That target runs toolchain consistency, source-header checks, deployment
checks, security drift checks, `go vet`, and the race test suite. It needs
`kubectl` for the deployment check. `make check-deploy` also needs `kubectl`.
`make check-toolchain` and `make check-drift` do not need Docker or Kubernetes.

If Docker or Kubernetes tools are available, you can also run:

```bash
docker compose config -q
kubectl kustomize deploy/kubernetes >/dev/null
```

Some checks are environment-dependent:

- Docker is not required for Go tests, but container smoke tests need a Docker
  daemon.
- No live Kubernetes cluster is configured in CI. The repository validates
  manifests without deploying them.
- Windows and macOS binaries are compiled in CI, not run in CI.
- A local `gitleaks` run is useful when available. CI runs a secret scan with
  the repository allowlist.

For the security test map, see
[Security Testing](docs/security-testing.md). For fuzz target details, see
[Fuzzing](docs/fuzzing.md).

## Report bugs

1. Search existing issues first.
2. Open a bug report with the repository issue form.
3. Include:
   - What you expected and what happened.
   - Steps to reproduce, with a minimal case if possible.
   - Watchman version or commit. Paste `watchman version` output when you can.
   - Operating system, deployment method, transport, and relevant settings.
   - Redacted logs or block details.
   - Whether you checked the known limitations.
4. Remove secrets, tokens, private keys, real evidence, hostnames, and personal
   data before you post.
5. Do not open a public issue for a security vulnerability. Use the private
   process in [SECURITY.md](SECURITY.md).

You can report documentation errors with the bug form or a direct pull request.

## Propose features

1. Search existing issues and documentation first.
2. Open a feature request with the repository issue form.
3. Describe:
   - The problem and current limitation.
   - The use case and who benefits.
   - A proposed behavior or design, if you have one.
   - Alternatives you considered.
   - The security impact. State whether the change affects mediation,
     enforcement, evidence, defaults, compatibility, or a trust boundary.
4. For a large change, wait for scope feedback before you invest in a full
   implementation. A feature request is a proposal, not approval.

The project may decline a feature if it conflicts with the security model,
adds an unsafe default, creates an unmaintainable burden, or lacks a clear use
case. Security boundaries and documented limitations must stay honest.

## Submit changes

1. Create a branch from `main`. The project does not enforce a branch naming
   format.
2. Keep the change focused. Separate unrelated refactoring from fixes and
   features when you can.
3. Add or update tests for behavior changes and security controls. For a bug
   fix, add a regression test that fails before the fix when practical.
4. Update documentation, configuration examples, and comments when behavior
   changes. Do not leave docs that describe the old behavior.
5. Update [CHANGELOG.md](CHANGELOG.md) under `Unreleased` when the change affects
   security, configuration, CLI, supported platforms, evidence format, release
   behavior, or another user-visible area. Internal refactoring that does not
   change behavior does not need a changelog entry.
6. Run the relevant checks from this guide. State what you ran and what you
   could not run because of your environment.
7. Open a pull request and fill in the pull request template. Link the related
   issue. Explain the security impact and any remaining limitation.
8. Address review comments or explain why a different approach is better. The
   project maintainer decides whether to merge a pull request.

Do not commit built binaries, coverage output, local evidence directories,
temporary keys, or unrelated generated files. Do not disable a test, weaken an
assertion, or hide an error just to make CI pass. Fix the cause.

## Contribution standards

### License and attribution

Watchman is distributed under the Apache License 2.0. Keep
[LICENSE](LICENSE) and [NOTICE](NOTICE) intact.

- Every `.go` and `.sh` file must include a copyright statement and
  `SPDX-License-Identifier: Apache-2.0` near the top. Use the same comment style
  as nearby files. Run `make source-header-check`.
- Do not add code under the Elastic License 2.0 or another non-Apache license.
  The source-header check rejects Elastic License 2.0 notices.
- Do not remove attribution notices from `NOTICE`.
- By submitting a contribution, you provide it under the Apache License 2.0,
  consistent with the repository license.

### Code quality

- Format Go code with `gofmt -s`. `make fmt-check` must pass.
- Keep the module tidy. `make tidy-check` must pass.
- Fix `go vet` findings and Staticcheck warnings. Do not suppress a warning
  without a clear reason in the change.
- Keep code and tests portable unless the code is explicitly platform-specific.
- Use bounded parsing, bounded resource use, and explicit error handling for
  untrusted input. Fail closed when a security check cannot complete safely.
- Add tests for new security invariants. Do not chase coverage numbers with
  tests that do not assert a requirement.

### Security behavior and defaults

- Do not weaken a default, an immutable safety-floor rule, TLS verification, the
  SSRF floor, evidence fail-closed behavior, or an authentication check without
  a clear security rationale, tests, documentation, and review.
- Every new outbound, inbound, or process path must be registered in the egress
  registry and covered by its call-site checks and tests. Update the threat
  model, known limitations, and review package when the trust boundary changes.
- Keep security claims accurate. State clearly what a control covers and what it
  does not cover. Do not describe internal tests as an independent audit or
  certification. Do not claim compliance with a framework unless the repository
  has a documented basis for that claim.
- Update [Known Limitations](docs/known-limitations.md) when you add or change a
  limit. Do not hide a known weakness to make a feature look stronger.

### Compatibility and documentation

- Explain any change to configuration keys, defaults, CLI behavior, policy
  precedence, evidence or receipt formats, supported platforms, or deployment
  requirements.
- Add or update configuration validation tests when you add a setting or change
  a default.
- Update the relevant documentation under `docs/` and the examples in
  `examples/` when behavior changes.
- If a change affects a documented security control, update
  [Security Model](docs/security-model.md),
  [Threat Model](docs/threat-model.md), and
  [Security Control Mapping](docs/security-control-mapping.md) where applicable.

## Security-sensitive contributions

Security-sensitive areas include:

- Network mediation, proxy handling, redirects, TLS interception, DNS
  resolution, destination classification, and the pinned dialer.
- SSRF, DLP, prompt-injection, entropy, Unicode, seed-phrase, and content
  scanners.
- Policy evaluation, immutable safety floor, admin API, approvals, containment,
  and kill switch.
- MCP and A2A transport, framing, authentication, tool policy, and baselines.
- Receipts, signatures, flight recorder, evidence verification, checkpoints,
  remote evidence, and export.
- Process supervision, filesystem safety, configuration security, telemetry
  redaction, and web or media sanitization.
- Release workflows, dependency pins, container and Kubernetes security,
  signing, and artifact verification.

For a security-sensitive change:

1. Follow [SECURITY.md](SECURITY.md). If the change fixes a vulnerability, do
   not publish exploit details before coordinated disclosure. Contact the
   maintainer privately first and use the private advisory flow when asked.
2. Describe the threat, trust boundary, attacker capability, and expected
   effect in the pull request.
3. Add focused regression tests. Add a failing input to the appropriate fuzz
   target corpus under `testdata/fuzz/<Target>/` when fuzzing found the issue.
   Include a failing-before-fix test when practical.
4. Run the relevant package tests, race tests, and `make security-assurance`.
   Run relevant fuzz smoke targets. State what you could not run.
5. Keep changes minimal and reviewable. Separate a security fix from unrelated
   features or refactors when possible.
6. For cryptographic changes, use the existing primitives and domain
   separation. Include test vectors, canonicalization checks, and a clear
   compatibility plan. Do not invent custom cryptography.
7. For dependency updates, run `go mod tidy`, `go mod verify`, and
   `govulncheck`. Check the license and security impact of the update. Do not
   add a dependency that is not needed.
8. For a new listener, outbound path, or configuration default, include tests
   that prove the safe default and the failure mode.

## Reporting Code of Conduct concerns

Follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report concerns privately to
the repository owner through a private contact method on the owner's GitHub
profile. Do not post personal details in a public issue.

## Questions

Open an issue for a general question if it is not answered in the
documentation. For security matters, use [SECURITY.md](SECURITY.md). The project
does not provide a guaranteed support or response time.
