# Watchman Public Launch Materials (Review Draft)

- Status: review draft only. Not approved for publication.
- Date prepared: 2026-12-22.
- Release version and date: pending project-owner approval. No git tag or published artifacts exist.
- Launch readiness: **NOT READY**. See the [Public Launch Readiness Audit](launch-readiness-audit.md).
- Use: This packet contains the ten requested public-facing drafts for owner review. Do not publish these materials until the launch blockers are closed or formally accepted and the project owner approves the release.
- Related review-only plan: [first-release-execution-plan.md](first-release-execution-plan.md).

## 1. Final README Review

**Result:** The existing `README.md` is accurate, complete for a source build, and does not need a rewrite. It explains what Watchman does, the problem it addresses, the security boundary, supported integrations, build and test commands, limitations, disclosure, contribution, and license.

**Corrections made in this review:**

- Added a pre-release status note. No versioned release or published binary artifacts exist yet.
- Corrected the configuration example wording. The example is a minimal standalone configuration and validates with `watchman check`; it is not an incomplete excerpt.

**Required before publishing binary release materials:**

- Add a binary release download and verification section to `README.md` and `docs/installation.md` after release artifacts exist and are signed.
- Confirm that GitHub private vulnerability reporting is enabled before presenting it as an active reporting route.
- Update the release status only after the project owner approves the release and the launch audit blockers are closed.
- Keep the no-independent-audit statement and the known limitations visible in release notes and announcements.

**Claims checked:**

- The CLI command table matches the current binary help output.
- Presets match `watchman presets`.
- No user adoption, customer deployment, performance benchmark, independent audit, or signed public release is claimed.
- No unsupported security phrase is used. The README states that Watchman mediates only the paths it controls.

## 2. First Release Announcement (Draft)

### Watchman: an open-source security boundary for AI agents

Watchman is an open-source, Go-based security boundary for AI agents. It gives teams one place to route supported agent traffic, inspect requests and responses, apply policy, record signed evidence, and respond to suspicious behavior.

AI agents now browse the web, call APIs, invoke MCP tools, read files, and run commands. Those actions create security risks at the boundary between the agent and the resources it uses. Prompts can contain hidden instructions. Responses can leak secrets. Requests can reach cloud metadata or private networks. Tool descriptions and results can change without review.

Watchman addresses those risks by mediating specific traffic paths:

- **Network traffic:** an HTTP fetch endpoint, forward HTTP proxy, CONNECT tunnel handling, optional TLS interception, WebSocket mediation, and SSE streaming inspection.
- **Agent tool traffic:** MCP over stdio, Streamable HTTP/SSE, and WebSocket, plus supported A2A message inspection.
- **Detection:** SSRF and destination checks, DNS validation and dial pinning, DLP and redaction, canary tokens, prompt-injection pattern checks, content entropy checks, hidden Unicode and instruction-file scanning, and tool poisoning and drift checks.
- **Enforcement:** policy decisions (`ALLOW`, `WARN`, `BLOCK`, `REQUIRE_APPROVAL`), single-use approvals, global and scoped kill switches, runtime containment, and supervised subprocess execution.
- **Evidence:** Ed25519-signed receipts, a hash-chained flight recorder, offline verification and export, and optional remote delivery.
- **Deployment assets:** Docker, Compose, and Kubernetes templates, plus GitHub Actions workflows for CI, fuzzing, security assurance, and release building.

Watchman is a user-space boundary. It reduces exposure on paths routed through it. It does not replace operating-system network isolation, endpoint security, or host hardening. It does not guarantee agent security. Direct sockets opened by a child process or an unproxied process are outside its mediation. HTTPS CONNECT payloads remain opaque unless TLS interception or a trusted TLS-terminating gateway is used. Pattern-based detection can miss new attacks.

This is the first public release. It has not received an independent external security audit. All security reports in the repository are project-authored internal work. Review the [known limitations](known-limitations.md) and the [security review readiness package](security-review/README.md) before deploying Watchman.

**Get started:**

```bash
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git
cd WatchmanAI

go build -trimpath -o watchman ./cmd/watchman
./watchman presets
./watchman generate config --preset balanced -o watchman.yaml
./watchman check --config watchman.yaml
./watchman test --config watchman.yaml --fail-on-gap
```

The balanced preset passes all 12 built-in test vectors. For a local end-to-end example, run the [MCP demonstration](../examples/demo/README.md):

```bash
make build
./examples/demo/run.sh
```

Read the [README](../README.md), [quick start](quick-start.md), [configuration guide](configuration.md), and [installation guide](installation.md) for more detail.

**Report security issues privately.** Do not open public issues with exploit details. Follow [SECURITY.md](../SECURITY.md). The repository does not publish a dedicated security email address. Use GitHub private vulnerability reporting when the project owner has enabled it.

Watchman is licensed under the Apache License 2.0.

## 3. Release Notes (Draft)

**Version:** to be assigned by the project owner.  
**Release date:** pending project-owner approval.

**Review note:** These notes describe the first public release plan. Version, date, and download links must be added only after the release workflow, verification, and owner sign-off complete. No release tag or published artifact currently exists.

### Summary

Watchman is an open-source, Go-based security boundary for AI agents. This first release provides network and MCP/A2A mediation, security inspection, policy enforcement, containment controls, signed evidence, and deployment assets under the Apache License 2.0.

### Highlights

- HTTP fetch proxy, forward HTTP proxy, CONNECT handling, optional TLS interception, WebSocket mediation, and SSE streaming inspection.
- MCP mediation over stdio, Streamable HTTP/SSE, and WebSocket, plus MCP response scanning and A2A inspection.
- SSRF and destination checks with DNS validation and pinned dialing, DLP and redaction, prompt-injection pattern checks, canary tokens, and file and skill scanning.
- Policy enforcement with immutable safety-floor rules, single-use approvals, global and scoped kill switches, containment, and supervised subprocess execution.
- Ed25519-signed receipts, hash-chained flight-recorder records, offline evidence verification and export, and optional remote evidence delivery.
- Seven configuration presets, strict YAML validation, and a deterministic self-test suite.

### Security improvements included in this release

- Fixed the response-scanning exemption issue where `response_scanning.exempt_domains` could bypass immutable core prompt-injection patterns.
- Hardened the MCP HTTP listener: non-loopback binds require a bearer token file, unapproved `Host` headers are rejected, and unconfigured cross-origin browser requests are rejected.
- Changed the default evidence failure policy to `fail_closed`.
- Enabled MCP input and tool scanning by default. Optional MCP controls print a startup warning when disabled.
- Made MCP bearer-token comparison constant-time.
- Added adversarial regression tests and expanded scheduled fuzz coverage to all 32 fuzz targets.

### Added and changed

- Added open-source governance files: contribution guide, code of conduct, issue and pull request templates, and CODEOWNERS.
- Added release engineering tooling: pinned Go toolchain version `1.26.12`, cross-platform build target, reproducible-build checks, release manifest, dependency inventory, SBOM generation, and artifact verification script.
- Added platform support, versioning, installation, integration, troubleshooting, and behavior documentation.
- Added the local MCP demonstration with signed evidence verification and tamper detection.
- Added the public launch readiness audit and these review-only launch materials.

### Release assets to produce and verify

When approved, the release workflow is designed to produce archives for Linux amd64/arm64, macOS amd64/arm64, and Windows amd64, plus per-target CycloneDX SBOMs, a checksum list, build metadata, a dependency inventory, a release manifest, and a multi-architecture container OCI archive. These files do not exist yet. Do not present local candidate builds as signed or attested releases.

### Known limitations

- Direct child-process or unproxied network traffic is not mediated. Use network namespaces, container egress policy, firewall rules, or Kubernetes NetworkPolicy to force traffic through Watchman.
- Opaque HTTPS CONNECT traffic is not inspected unless TLS interception or a trusted TLS-terminating gateway is enabled.
- Prompt-injection and DLP detection are pattern- and heuristic-based. They can miss new or transformed payloads and can produce false positives.
- Streaming inspection has a bounded window. Content already forwarded cannot be retracted.
- Remote evidence delivery does not prove receiver-side retention or immutability.
- Container and Kubernetes runtime behavior was validated in Stage 17 on Linux
  arm64 hosts and a single-node kind cluster. Linux amd64 container runtime,
  Windows runtime behavior, and the GitHub-hosted release signing path remain
  unvalidated.
- No independent external security audit has been performed.

See the full [known limitations](known-limitations.md) and [platform support](platform-support.md) for details.

### Verification status

Local repository checks passed for security assurance, race tests, integration tests, reproducibility checks, configuration validation, and documentation checks. These are local results. The signed release workflow, strict artifact verification, and Linux amd64 container runtime validation remain open release gates; Stage 17 recorded Linux arm64 container and single-node kind results.

### Installation and disclosure

See the [installation instructions](#5-installation-instructions) in this packet and [SECURITY.md](../SECURITY.md) for private vulnerability reporting.

## 4. Feature Overview

### What Watchman does

Watchman is an application-level security boundary for AI-agent traffic. It mediates supported network and tool paths, applies detection and policy, enforces decisions, and records verifiable evidence.

### Problem it addresses

Agent actions cross several trust boundaries: the model, the agent process, network destinations, MCP servers, tools, local files, and subprocesses. A single request can leak data, reach a cloud metadata endpoint, accept a malicious tool result, or invoke a dangerous tool. Watchman gives operators a controlled point for inspection, policy, containment, and evidence on supported paths.

### How the security boundary works

1. The agent or tool sends supported traffic to a Watchman listener or proxy command.
2. Watchman validates the request framing, destination, headers, body, MCP messages, or stream content.
3. The detection engine produces findings. The policy engine combines them with mode, policy rules, approvals, containment, and kill-switch state.
4. The enforcement layer allows, warns, blocks, requires approval, contains, or kills the action.
5. Watchman records the decision as a signed receipt and hash-chained evidence record when configured.
6. The request is forwarded or blocked, and the decision is visible in responses, headers, logs, metrics, and evidence.

The boundary is only as wide as the mediated path. A process that talks directly to the network, a local Unix socket, or an unmediated browser path is outside it.

### Supported integrations

| Integration | Support |
|---|---|
| HTTP fetch endpoint | `/fetch` for HTTP/HTTPS GET and POST with SSRF, DNS pinning, request/response inspection, redirect checks, and evidence. |
| Forward proxy | Plain HTTP proxy and CONNECT tunnels. TLS interception is optional and requires a locally trusted CA. |
| WebSocket | Bidirectional text-frame mediation with compression stripping and frame limits. Binary frames are blocked by default. HTTP/2 extended CONNECT is not supported. |
| MCP | Stdio subprocess proxy, Streamable HTTP/SSE reverse listener, HTTP/SSE bridge to an upstream, WebSocket bridge, and offline `mcp scan`. |
| A2A | Supported Agent Card and message inspection through the MCP proxy when `a2a_scanning` is enabled. |
| Local execution | `watchman exec` supervises subprocesses with workspace checks, environment sanitization, and process-tree teardown. Child network sockets remain outside Watchman. |
| Files and skills | File scanning for hidden Unicode and instruction-file risks; skill inventory, script inspection, and lock-file checks. |
| CLI and configuration | 24 top-level commands, seven presets, strict YAML validation, and offline decision explanation. |
| Evidence and controls | Signed receipts, flight recorder, offline verification/export, remote delivery, approvals, kill switches, containment, and admin API. |
| Deployment | Dockerfile, Compose file, Kubernetes manifests, and CI/fuzzing/security/release workflows. Container and cluster runtime checks remain unverified in the authoring environment. |

### What Watchman does not protect against

- Arbitrary host-level activity or direct sockets opened outside its proxy listeners, including child processes spawned by `watchman exec` or an MCP stdio bridge.
- Inner payloads of opaque HTTPS CONNECT tunnels unless TLS interception or a trusted TLS-terminating gateway is deployed.
- Every possible prompt injection, secret, or transformed payload. Detection uses bounded patterns, decoders, and heuristics.
- Complete content-history analysis beyond streaming inspection windows.
- Receiver-side evidence retention or immutability. Watchman can transmit and verify records; the remote system must store them under its own controls.
- Kernel, hypervisor, container escape, model alignment, or third-party server safety.

## 5. Installation Instructions

### Option A: Build from source (current repository path)

Requirements:

- Git.
- Go 1.26.0 or later. The repository pins `toolchain go1.26.12`; use Go 1.26.12 for release and security checks.
- A supported platform: macOS, Linux, or Windows. Read [Platform Support](platform-support.md) for platform-specific limits.

```bash
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git
cd WatchmanAI

go build -trimpath -o watchman ./cmd/watchman
./watchman version
```

`make build` also works. It injects version metadata.

Optional: install the binary on your `PATH`:

```bash
install -m 0755 ./watchman /usr/local/bin/watchman
watchman version
```

Create and validate a starting configuration:

```bash
mkdir -p ~/.watchman
cp configs/balanced.yaml ~/.watchman/watchman.yaml

./watchman check --config ~/.watchman/watchman.yaml
./watchman test --config ~/.watchman/watchman.yaml --fail-on-gap
```

The balanced preset passes 12 of 12 built-in test vectors. Start the proxy with:

```bash
./watchman run --config ~/.watchman/watchman.yaml --forward --ws
```

The balanced preset listens on `127.0.0.1:8888`. Starting the proxy does not intercept other host processes. Configure each agent or tool to use the proxy. Review [Quick Start](quick-start.md) and [Configuration](configuration.md) before routing real traffic.

### Option B: Install a published binary (after release approval)

No release tag or binary assets exist yet. After the project owner approves the release and the signed release workflow completes:

1. Download all assets from the GitHub Release page. The checksum list, manifest, and verification script cover all five platform archives and their SBOMs.
2. Verify checksums. On macOS, download all assets first because `shasum` has no `--ignore-missing` option. If you download one platform only, remove the other platform lines from a copy of the checksum file.
3. Verify signatures and provenance with `cosign`, `gh`, and `--strict` using [Artifact Verification](artifact-verification.md).
4. Extract your platform archive, check `./watchman version`, and follow the validation steps above.

Do not use an artifact whose checksum, signature, or attestation check fails. The full commands and trust limits are in [Artifact Verification](artifact-verification.md) and [SBOM and Provenance](sbom-and-provenance.md).

### Container and Kubernetes assets

```bash
docker compose config
kubectl kustomize deploy/kubernetes/
```

Stage 17 validated the image, Compose, and Kubernetes manifests on Linux arm64 hosts and a single-node kind cluster. Linux amd64 container runtime, multi-node clusters, other CNI/storage combinations, and production deployment remain unverified. Treat the supplied configurations as starting points and test them in your environment. See [Docker Deployment](deployment-docker.md), [Kubernetes Deployment](deployment-kubernetes.md), [Container Security](container-security.md), and [Platform Support](platform-support.md).

## 6. Demonstration Instructions

The repository includes a local MCP demonstration. It sends real JSON-RPC requests through Watchman to a local fixture and shows ALLOW, WARN, BLOCK, prompt-injection blocking, DLP blocking, signed evidence, offline verification, and tamper detection.

Requirements: Go 1.26 or later, Python 3.9 or later, `curl`, and a local checkout.

Quick run from the repository root:

```bash
make build
./examples/demo/run.sh
```

Expected result: all five demonstration cases match expectations, evidence verifies as `VALID` with 11/11 signed events, and the script exits with code `0`.

Useful options:

```bash
# Use a binary from another location
WATCHMAN_BIN=/path/to/watchman ./examples/demo/run.sh

# Keep the temporary demo directory for inspection
KEEP_DEMO_WORKDIR=1 ./examples/demo/run.sh
```

The demo uses loopback HTTP, allows local loopback targets in its configuration, and stores its signing key in a temporary directory. Do not copy the demo policy to a production environment. The full manual steps, expected output, and tamper test are in [examples/demo/README.md](../examples/demo/README.md). The fixture is documented in [examples/local-mcp/README.md](../examples/local-mcp/README.md).

## 7. Known Limitations

Watchman is a boundary for mediated paths, not a guarantee of agent security. The complete register is in [Known Limitations](known-limitations.md).

- **Unmediated network paths:** direct sockets opened by a child process, `watchman exec`, an MCP stdio child, or any unproxied host process bypass proxy inspection. Deploy OS network isolation, firewall rules, container egress policy, or Kubernetes NetworkPolicy to force traffic through Watchman.
- **Opaque HTTPS:** CONNECT tunnels expose only destination, port, and optional SNI metadata unless TLS interception is enabled with a trusted local CA or traffic is terminated at a trusted egress gateway. Inner payload DLP and prompt-injection inspection do not run by default.
- **Detection limits:** prompt-injection and DLP detection use patterns, bounded decoding, and heuristics. They can miss new, transformed, or paraphrased payloads and can produce false positives. There is no model-level guarantee.
- **Streaming limits:** inspection uses a bounded rolling window (default 512 bytes). Content split beyond the window is not reassembled. Content already forwarded cannot be retracted. `/fetch` buffers the response; SSE streaming applies to forward and intercepted proxy responses.
- **WebSocket limits:** binary frames are blocked by default; if explicitly allowed, their content is not inspected. HTTP/2 extended CONNECT and HTTP/3/QUIC are not supported.
- **MCP and A2A limits:** tool policy, session binding, and tool-chain detection are opt-in. Baselines use operator-supplied target strings and hashes, not cryptographic server identity. Pattern checks are heuristic.
- **Evidence limits:** remote delivery does not prove retention or immutability. A local attacker with the signing key can rewrite the local chain. Single-writer evidence storage limits horizontal scaling. `fail_closed` can reduce availability when evidence storage fails.
- **Platform limits:** Windows POSIX file modes and ownership checks are not enforced, and the Windows `LockFileEx` and Job Object paths are compiled but not runtime-validated; use NTFS ACLs. Linux Landlock, seccomp, and user namespaces are not applied by Watchman; `sandbox.network_mode: deny` uses `CLONE_NEWNET` and fails closed without `CAP_SYS_ADMIN`. macOS Seatbelt applies filesystem profiles and an all-or-nothing child network deny, not per-rule network policy. `js/wasm` cannot spawn subprocesses. Stage 19 local runtime checks passed on macOS arm64, Linux arm64 (VM), and Linux amd64 (QEMU); native Linux amd64, macOS amd64, and Windows runtime remain unverified, and CI has no macOS, Windows, or Linux arm64 runtime job.
- **Deployment and release limits:** Stage 17 validated Docker, Compose, and a single-node kind cluster on Linux arm64; Linux amd64 container runtime, multi-node CNI/storage behavior, and production deployment require further validation. Base images and the Kubernetes init container are digest-pinned, but the deployment Watchman image reference is a release placeholder. Container images are not claimed reproducible. Keyless signing and GitHub attestations have not been executed on a reviewed release tag. SBOM checks are structural. No independent external security audit has been performed.

## 8. Security Disclosure

Do not report vulnerabilities in public issues, pull requests, discussions, or social media. Read the full [Security Policy](../SECURITY.md).

The policy covers:

- Scope and good-faith research.
- Information to include in a private report.
- Severity assessment and initial triage.
- Remediation and coordinated disclosure.
- Public advisories and supported versions.

The repository does not publish a dedicated security email address. Use GitHub private vulnerability reporting for the repository. **Before public launch, the project owner must enable GitHub private vulnerability reporting and verify that the report button and advisory link work.** If the private route is unavailable, ask the maintainer for a private channel without sharing exploit details.

Do not include live credentials, private keys, real evidence, or production data in a report.

## 9. Contribution Information

Watchman is an independent open-source project under the Apache License 2.0. Contributions are welcome on a best-effort basis. There is no guaranteed response or review time.

Start with [CONTRIBUTING.md](../CONTRIBUTING.md) and follow [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md).

Ways to contribute:

- Report reproducible bugs with the repository bug report form.
- Propose features with the feature request form before writing a large change.
- Open focused pull requests with tests, documentation updates, and a changelog entry when behavior changes.
- Report security vulnerabilities privately through [SECURITY.md](../SECURITY.md).
- Improve documentation, examples, and tests.

Before opening a pull request, run the relevant checks:

```bash
make tidy-check
make source-header-check
make fmt-check
make vet
go test -count=1 ./...
go test -race -count=1 ./...
make staticcheck
make security-assurance
```

Security-sensitive changes need a regression test, a threat and trust-boundary description, and the security-sensitive contribution rules in [CONTRIBUTING.md](../CONTRIBUTING.md). Do not include secrets, private keys, real evidence, built binaries, or generated output. Keep `LICENSE` and `NOTICE` intact. Do not describe internal tests as an independent audit.

## 10. Roadmap Summary

Watchman has no release cadence commitment and no promised dates. The roadmap below comes from the launch audit, security closure report, and documented limitations. Items are priorities, not commitments.

### Before the first public release

1. Review and commit the full source tree. Build and tag only from a clean reviewed commit.
2. Record project-owner acceptance of the two High architectural risks with deployment guardrails, or block release for architectural work: direct child/unproxied network bypass and opaque HTTPS without TLS interception.
3. Enable GitHub private vulnerability reporting and confirm that the disclosure route works.
4. Run the release workflow on an approved tag and verify keyless signatures, GitHub attestations, checksums, manifest, and strict artifact verification.
5. Build and smoke-test the container image, pin base images by digest, and test Compose and Kubernetes behavior or remove those deployment claims from the release scope.
6. Align platform support claims with actual runtime evidence and add binary release installation instructions.
7. Configure branch protection, release-tag rulesets, and repository security settings.

### Next hardening priorities

- Improve guidance and integration for OS-level egress isolation around child processes and unproxied workloads.
- Add runtime tests for supported platforms, live deployment checks, TLS interception deployments, and a real remote evidence sink.
- Close the partial adversarial test gaps recorded in Phase 9.4 and verify Windows process and file behavior.
- Exercise the release signing path on GitHub-hosted runners and document registry digest signing only after it is implemented.
- Consider dependency update automation and additional deterministic fuzz corpora.
- Prepare for an independent external security review after freezing a reviewed commit and recording owner risk decisions. The [security review readiness package](security-review/README.md) is prepared, but no independent review has been performed.

## Publishing Status

This packet is ready for project-owner review only. It must not be published while the launch audit decision remains **NOT READY**. No commit, tag, release, image, announcement, or public post was created.
