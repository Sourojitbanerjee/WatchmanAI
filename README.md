# WATCHMAN

### The Security Boundary for AI Agents.

**Inspect. Enforce. Contain. Verify.**

Watchman is an open-source, Go-based security boundary designed to protect AI-agent interactions with tools, networks, files, MCP servers, and external services.

It brings together network mediation, prompt-injection detection, data-loss prevention, SSRF protection, tool inspection, policy enforcement, runtime containment, and cryptographically verifiable security evidence.

As AI agents gain the ability to browse the internet, execute commands, access credentials, invoke tools, and interact with infrastructure, the security boundary around those capabilities becomes increasingly important.

**Watchman is built to make that boundary observable, enforceable, and auditable.**

[GitHub Repository](https://github.com/Sourojitbanerjee/WatchmanAI) · [Installation](docs/installation.md) · [Quick Start](docs/quick-start.md) · [Architecture](docs/architecture.md) · [Security Model](docs/security-model.md) · [Contributing](CONTRIBUTING.md) · [Documentation](docs/)

**Release status:** Watchman is pre-release. No versioned release or published binary artifacts exist yet. See the [Public Launch Readiness Audit](docs/launch-readiness-audit.md) for current status.

---

## Security at the Agent Boundary

AI agents operate across multiple trust boundaries.

A seemingly harmless instruction can influence a tool call. A compromised MCP server can introduce malicious tool descriptions. An unrestricted network request can expose cloud metadata. A credential can leak through an agent's request or response.

Traditional application security controls do not automatically understand these agent-specific interactions.

Watchman introduces an application-level security layer between agents and the resources they interact with.

```mermaid
flowchart TB
    A["AI Agents"]
    B["Agent Integrations"]
    C["WATCHMAN SECURITY BOUNDARY"]

    subgraph C["WATCHMAN"]
        D["Protocol & Transport Mediation"]
        E["Security Inspection Engine"]
        F["Policy & Enforcement Engine"]
        G["Runtime Containment"]
        H["Verifiable Evidence"]
        D --> E --> F
        F --> G
        F --> H
    end

    I["External Tools & MCP Servers"]
    J["APIs & Network Destinations"]
    K["Files & Execution Environments"]
    L["Audit & Evidence Systems"]

    A --> B --> D
    D --> I
    D --> J
    G --> K
    H --> L
```

Watchman is designed to inspect and control interactions at the boundaries it mediates. It does not claim to control arbitrary host-level activity outside those boundaries.

---

## Core Capabilities

| Security domain | Capabilities |
|---|---|
| Network security | SSRF detection, DNS resolution validation, destination classification, redirect validation and controlled outbound dialing |
| Data loss prevention | Credential, token, secret and sensitive-data detection, redaction and canary-token detection |
| Prompt-injection defense | Detection of suspicious instructions in agent inputs, tool responses and inspected content |
| MCP security | Tool inspection, argument and response scanning, tool poisoning detection and tool drift monitoring |
| A2A security | Inspection of supported agent-to-agent protocol interactions |
| Web security | HTTP forwarding, CONNECT tunneling, optional TLS interception and WebSocket mediation |
| File security | File inspection, hidden Unicode detection and AI instruction-file scanning |
| Skill security | Skill inventories, script inspection, security findings and persistent baseline management |
| Policy enforcement | ALLOW, WARN, BLOCK and REQUIRE_APPROVAL decision handling |
| Runtime containment | Kill switches, bounded session and agent containment, supervised subprocess execution |
| Security evidence | Ed25519-signed receipts, hash-chained flight recorder and offline evidence verification |
| Deployment security | Docker, Compose, Kubernetes manifests and continuous security assurance workflows |

## Architecture

Watchman is organized around independent security components rather than a single detection mechanism.

### 1. Detection engine

The detection engine evaluates potentially dangerous inputs before they reach protected execution or network boundaries.

Its inspection capabilities include:

- URL and destination analysis.
- SSRF and cloud metadata protection.
- DNS resolution and destination validation.
- Sensitive information and credential detection.
- Prompt-injection pattern detection.
- Content entropy analysis.
- Request and response inspection.
- Hidden Unicode and instruction-file detection.
- Tool-definition and tool-response inspection.
- Seed-phrase and cryptocurrency-address detection.

Detection is supported by normalization, bounded parsing, configurable policies and an immutable safety floor.

### 2. Network and protocol mediation

Watchman provides runtime mediation for supported network and agent communication paths.

Supported mechanisms include:

- HTTP fetch proxy.
- Forward HTTP proxy.
- CONNECT tunneling.
- Optional TLS interception.
- WebSocket proxying.
- MCP over standard input/output.
- MCP Streamable HTTP and SSE bridges.
- MCP WebSocket mediation.
- MCP HTTP reverse proxy.
- Supported A2A message inspection.

Outbound dialing uses validated destinations and IP-pinning mechanisms to reduce DNS-rebinding and destination-validation races.

### 3. Policy and enforcement engine

Detection and enforcement are separate responsibilities.

Watchman evaluates security findings against its policy engine and produces controlled decisions.

| Decision | Meaning |
|---|---|
| `ALLOW` | Permit the inspected operation |
| `WARN` | Permit with a security warning |
| `BLOCK` | Deny the operation |
| `REQUIRE_APPROVAL` | Require an authorized approval before proceeding |

The enforcement architecture also provides:

- Unified decision precedence.
- Immutable safety-floor protections.
- Global, agent and session kill switches.
- Bounded runtime containment.
- Single-use, cryptographically bound approvals.
- Authenticated administrative API.
- Supervised subprocess execution.

Disabling ordinary enforcement does not disable immutable safety-floor protections.

### 4. Verifiable security evidence

Security decisions should be independently inspectable.

Watchman implements a verifiable evidence system built around:

- Ed25519 cryptographic signatures.
- Canonical security receipts.
- Hash-chained flight-recorder records.
- Sequence and integrity verification.
- Offline evidence verification.
- Structured JSON and JSONL exports.
- Remote evidence delivery.
- Signed checkpoints.

Evidence verification distinguishes between:

`VALID` · `INVALID` · `INCOMPLETE` · `UNTRUSTED` · `UNSUPPORTED`

Remote delivery and successful transmission do not independently guarantee that a receiving system has retained immutable evidence. Storage guarantees remain the responsibility of the receiving infrastructure.

---

## Security Architecture

### Defense in depth

Watchman does not rely on one detector or one enforcement mechanism.

Its architecture combines multiple security layers:

```text
                    UNTRUSTED INPUT
                          |
                          v
                 INPUT NORMALIZATION
                          |
                          v
                DESTINATION VALIDATION
                          |
                          v
                  SECURITY SCANNING
                          |
             +------------+------------+
             |            |            |
             v            v            v
           SSRF          DLP       INJECTION
             |            |            |
             +------------+------------+
                          |
                          v
                  POLICY EVALUATION
                          |
             +------------+------------+
             |            |            |
             v            v            v
           ALLOW        WARN         BLOCK
                          |
                          v
                 RUNTIME ENFORCEMENT
                          |
                          v
                SECURITY EVIDENCE
                          |
                          v
                 INDEPENDENT REVIEW
```

### Immutable safety floor

Watchman maintains security protections that cannot be weakened by ordinary configuration overrides.

These include protections for critical cloud metadata destinations, dangerous address classes, malformed security-sensitive inputs, and immutable DLP protections.

Destination validation is designed to prevent DNS-rebinding attacks by validating concrete resolved addresses at connection time.

### Resource exhaustion protection

Security inspection itself must remain resilient under hostile traffic.

The runtime includes bounded resource controls for supported transports, including connection and concurrency limits, DNS controls, session limits, and bounded inspection mechanisms.

The objective is to prevent resource saturation from silently disabling mandatory security enforcement.

### Protocol hardening

Protocol parsing is part of the security boundary.

Watchman includes protections against ambiguous HTTP framing, malformed messages, unsafe protocol transitions, and relevant request/response parsing discrepancies.

### Security assurance

Watchman's security assurance infrastructure includes:

- Automated security regression tests.
- Go race-detector testing.
- Static analysis.
- Dependency vulnerability scanning.
- Secret scanning.
- Fuzz testing.
- Cross-platform compilation checks.
- Deployment configuration validation.
- Security configuration drift detection.

See [Continuous Security Assurance](.github/workflows/security-continuous.yml).

---

## Project Status

<details>
<summary><strong>Implementation roadmap and engineering milestones</strong></summary>

| Phase | Engineering area | Status |
|---|---|---|
| Phase 1 | Configuration foundation and CLI | Implemented |
| Phase 2 | Detection engine and security scanning | Implemented |
| Phase 3 | Network, MCP and agent communication mediation | Implemented |
| Phase 4 | Enforcement, approvals and runtime isolation | Implemented |
| Phase 5 | Cryptographic evidence and flight recorder | Implemented |
| Phase 6 | Remote evidence, deployment and release engineering | Implemented in repository; see individual deployment and release limitations |
| Phase 7 | Extended security capabilities and hardening | Implemented; see Phase 7 reports |
| Phase 8 | Network boundary audit, protocol hardening, adversarial testing and continuous assurance | Implementation and phase reports present |
| Phase 9 | Security audit, remediation, adversarial validation and closure | Reports present; two High architectural risks remain open and need owner acceptance |
| Phase 10 | Release engineering and release candidate validation | Build, signing and verification tooling present; validation blockers recorded; no release tag exists |
| Phase 11 | Installation, integration, troubleshooting and behavior documentation | Implemented |
| Phase 12 | Framework mapping, disclosure policy and independent review package | Documentation present; no independent audit has been performed |
| Phase 13 | Open-source governance and repository maintenance | Governance documents, maintenance review, and documentation validation report present |
| Phase 14.1 | Public launch readiness audit | Audit complete; NOT READY pending owner approval and open launch blockers |

Phase 8 includes architecture auditing, network-path classification, DNS and network enforcement, protocol hardening, resource resilience, policy integrity, end-to-end testing, adversarial testing, performance assessment and continuous security assurance.

Completion reports and supporting security documentation are available in [`docs/security/`](docs/security/).

**Important:** An implemented feature, a passing local test, a validated CI workflow and a production deployment are different levels of evidence. Watchman documents these separately and does not treat them as interchangeable.

</details>

---

## Quick Start

### Requirements

- Go 1.26 or later.
- Git.
- macOS, Linux or Windows with the relevant platform-specific security limitations observed.

The repository's Go module currently specifies Go 1.26.0. CI uses Go 1.26.12.

### 1. Clone the repository

```bash
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git

cd WatchmanAI
```

### 2. Build Watchman

```bash
go build -trimpath -o watchman ./cmd/watchman
```

Verify the binary:

```bash
./watchman version
```

### 3. Select a configuration preset

Watchman provides several configuration presets:

| Preset | Intended use |
|---|---|
| `balanced.yaml` | Balanced inspection and monitoring |
| `strict.yaml` | Strict enforcement |
| `audit.yaml` | Security auditing |
| `generic-agent.yaml` | Generic agent integration |
| `claude-code.yaml` | Claude Code-oriented configuration |
| `cursor.yaml` | Cursor-oriented configuration |
| `hostile-model.yaml` | More restrictive hostile-input testing |

Start with the balanced preset:

```bash
mkdir -p ~/.watchman

cp configs/balanced.yaml ~/.watchman/watchman.yaml
```

Review the configuration before using it in an environment with real agent traffic.

### 4. Validate configuration

```bash
./watchman check \
  --config ~/.watchman/watchman.yaml
```

### 5. Run security test vectors

```bash
./watchman test \
  --config ~/.watchman/watchman.yaml
```

### 6. Start the network proxy

```bash
./watchman run \
  --config ~/.watchman/watchman.yaml \
  --forward \
  --ws
```

The example balanced configuration listens on `127.0.0.1:8888`.

Configure supported agent integrations to route their traffic through Watchman. Starting the proxy alone does not automatically intercept every process or network request on the host.

For a local MCP demonstration that shows ALLOW, WARN, BLOCK, signed evidence, and offline verification, see the [MCP demonstration](examples/demo/README.md).

---

## CLI Reference

Watchman provides a command-line interface for security inspection, runtime mediation, enforcement and evidence operations.

| Command | Purpose |
|---|---|
| `watchman version` | Display build and toolchain information |
| `watchman presets` | List built-in configuration presets |
| `watchman generate config` | Generate a configuration file from a preset |
| `watchman check` | Validate configuration and optionally scan a URL |
| `watchman health` | Perform liveness and readiness checks |
| `watchman test` | Execute deterministic security test vectors |
| `watchman explain` | Explain security decisions and findings |
| `watchman scan` | Inspect files and directories |
| `watchman skill-scan` | Inspect AI skills and referenced scripts |
| `watchman canary` | Generate synthetic canary-token configurations |
| `watchman signing` | Manage Ed25519 keys and signatures |
| `watchman rules` | Manage signed security-rule bundles |
| `watchman run` | Start the network mediation runtime |
| `watchman mcp scan` | Inspect MCP JSON-RPC responses |
| `watchman mcp proxy` | Mediate supported MCP transports |
| `watchman mcp baseline` | Show or approve the persistent MCP tool baseline |
| `watchman telemetry status` | Show metrics binding and exporter configuration |
| `watchman tls` | Manage the local TLS interception CA |
| `watchman killswitch` | Manage emergency kill switches |
| `watchman contain` | Manage runtime containment |
| `watchman approve` | Review and manage approval requests |
| `watchman exec` | Execute supervised subprocesses |
| `watchman sandbox probe` | Report platform isolation capabilities |
| `watchman evidence` | Record, inspect, verify and export security evidence |

Full command syntax and examples:

[CLI Reference](docs/cli.md)

More guides:

- [Installation](docs/installation.md)
- [Quick Start](docs/quick-start.md)
- [Configuration Reference](docs/configuration.md)
- [MCP Integration](docs/mcp-integration.md)
- [Integration Examples](docs/integration-examples.md)
- [Security Behavior Examples](docs/security-behavior-examples.md)
- [Common Failure Explanations](docs/common-failure-explanations.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Security Control Mapping](docs/security-control-mapping.md)
- [Independent Security Review Readiness Package](docs/security-review/README.md)
- [Repository Maintenance Report](docs/maintenance-report.md)
- [Documentation Validation Report](docs/documentation-validation-report.md)
- [Public Launch Readiness Audit](docs/launch-readiness-audit.md)

---

## Configuration

Watchman uses YAML-based configuration with strict schema validation.

Configuration supports:

- Security modes and enforcement settings.
- Network allowlists and blocklists.
- SSRF and destination policies.
- Request and response scanning.
- DLP and canary tokens.
- Prompt-injection detection.
- MCP input and tool inspection.
- TLS interception.
- Streaming inspection.
- Resource limits.
- Runtime containment.
- Evidence storage and signing.
- Logging and telemetry.

Example:

```yaml
version: 1

mode: balanced
enforce: true

dlp:
  enabled: true
  scan_env: true
  include_defaults: true

mcp_input_scanning:
  enabled: true
  action: warn
  on_parse_error: block

mcp_tool_scanning:
  enabled: true
  action: warn
  detect_drift: true

flight_recorder:
  enabled: true
  redact: true
  sign_checkpoints: true

logging:
  format: json
  output: stdout
  level: info
```

This is a minimal standalone configuration example. It validates with `watchman check`. Use one of the supplied presets for a full starting policy.

**Configuration documentation:** [docs/configuration.md](docs/configuration.md)

---

## Deployment

Watchman includes deployment assets for containerized and orchestrated environments.

### Docker

Build the container image:

```bash
docker build -t watchman:local .
```

See [Docker Deployment](docs/deployment-docker.md).

### Docker Compose

A Compose configuration is provided:

```bash
docker compose config
```

Review environment variables, persistent storage, secret permissions and network exposure before deployment.

### Kubernetes

Deployment manifests and Kustomize configuration are provided under:

```text
deploy/kubernetes/
```

Validate the deployment configuration:

```bash
kubectl kustomize deploy/kubernetes/
```

See [Kubernetes Deployment](docs/deployment-kubernetes.md).

Deployment configurations are starting points, not substitutes for environment-specific security review.

---

## Testing and Development

Watchman is designed to be testable at multiple levels.

### Run all Go tests

```bash
go test -count=1 ./...
```

### Run race detection

```bash
go test -race -count=1 ./...
```

### Static analysis

```bash
go vet ./...
```

### Formatting verification

```bash
gofmt -l .
```

### Run fuzz smoke tests

```bash
make fuzz-smoke
```

### Run security assurance checks

```bash
make security-assurance
```

### Run individual security checks

```bash
make check-toolchain
make check-deploy
make check-drift
make staticcheck
```

Some targets require additional tools, including Staticcheck and the Go toolchain specified by the repository.

For local development setup, contribution standards, and the full check list, see [CONTRIBUTING.md](CONTRIBUTING.md).

For the full testing strategy, see [Security Testing](docs/security-testing.md) and [Fuzzing](docs/fuzzing.md).

---

## Security Limitations and Trust Boundaries

Watchman is a security boundary, not a claim of complete host compromise prevention.

Understanding its limitations is essential to deploying it correctly.

| Boundary | Limitation |
|---|---|
| Direct process networking | A subprocess or host process opening sockets outside Watchman's mediation can bypass application-level inspection. |
| HTTPS CONNECT | Opaque tunnels cannot have their encrypted inner payload inspected without TLS interception. |
| TLS interception | Full HTTPS content inspection requires appropriate CA installation and trust configuration. |
| Prompt injection | Detection uses patterns and heuristics and cannot guarantee detection of every novel attack. |
| DLP | New, transformed or obfuscated secrets may evade detection. |
| Streaming inspection | Cross-event detection has a bounded inspection window. |
| WebSockets | Cross-message inspection is not equivalent to complete arbitrary message-history analysis. |
| Windows | POSIX file-permission enforcement is not available; use appropriate NTFS ACLs. |
| Linux isolation | Landlock, seccomp and user namespaces are not applied by Watchman; process isolation depends on supported kernel features. |
| JavaScript/WASM | Compilation is supported, but subprocess execution and POSIX file-mode enforcement are unavailable. |
| Kubernetes | The supplied manifests are designed for a single replica and have documented network-policy assumptions. |
| Remote evidence | Successful transmission does not prove immutable receiver-side retention. |

For host-level egress enforcement, pair Watchman with appropriate operating-system firewall rules, container isolation or Kubernetes NetworkPolicies.

For the complete limitations register, see [Known Limitations](docs/known-limitations.md). For target status and release metadata rules, see [Platform Support](docs/platform-support.md) and [Versioning](docs/versioning.md).

For the detailed security assessment, see:

- [Phase 8 Architecture](docs/security/phase-8-architecture.md)
- [Phase 8 Threat Model](docs/security/phase-8-threat-model.md)
- [Phase 8 Security Review](docs/security/phase-8-security-review.md)
- [Phase 8 Red-Team Report](docs/security/phase-8.8-redteam-report.md)
- [Phase 8.10 Assessment](docs/security/phase-8.10-assessment-report.md)
- [Phase 8.11 Completion Report](docs/security/phase-8.11-completion-report.md)

---

## Repository Structure

```text
WatchmanAI/
│
├── cmd/
│   └── watchman/             # Application entry point
│
├── configs/                  # Security configuration presets
│
├── internal/
│   ├── scanner/              # Detection and scanning engine
│   ├── network/              # Network validation and dialing
│   ├── proxy/                # HTTP and network mediation
│   ├── mcp/                  # MCP and A2A security
│   ├── enforce/              # Policy enforcement
│   ├── approval/             # Approval workflow
│   ├── containment/          # Runtime containment
│   ├── killswitch/           # Emergency controls
│   ├── process/              # Process supervision
│   ├── receipt/              # Signed security receipts
│   ├── flightrecorder/       # Evidence recording
│   ├── evidence/             # Evidence verification and delivery
│   ├── telemetry/            # Runtime metrics
│   └── ...                   # Supporting security packages
│
├── deploy/
│   ├── docker/               # Docker deployment configuration
│   └── kubernetes/           # Kubernetes manifests
│
├── docs/
│   ├── security/             # Security assessments and phase reports
│   ├── architecture.md
│   ├── configuration.md
│   ├── security-model.md
│   ├── security-testing.md
│   └── known-limitations.md
│
├── scripts/                  # Validation and security tooling
│
├── .github/
│   ├── workflows/            # CI, fuzzing, continuous assurance and release
│   ├── ISSUE_TEMPLATE/       # Bug and feature request forms
│   ├── CODEOWNERS            # Repository ownership
│   └── pull_request_template.md
│
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── Dockerfile
├── SECURITY.md
├── compose.yaml
├── Makefile
├── go.mod
├── LICENSE
├── NOTICE
└── README.md
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, test commands, bug reports, feature proposals, pull request standards, and security-sensitive contribution rules. All participants must follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Security Disclosure

Security vulnerabilities should not be disclosed through public issues containing sensitive exploit details.

See [SECURITY.md](SECURITY.md) for the vulnerability disclosure and response process. It covers the reporting channel, information to include, triage, severity assessment, remediation, coordinated disclosure, public advisories, and supported versions.

The repository does not publish a dedicated security email address. Use the repository private vulnerability reporting route when it is enabled. If that route is unavailable, ask the maintainer for a private channel without sharing technical details in public.

Do not include live credentials, private keys, or sensitive production data in a report.

---

## Technology

Watchman is implemented primarily in Go.

| Technology | Role |
|---|---|
| Go | Core implementation and runtime |
| YAML | Configuration and policy presets |
| Ed25519 | Digital signatures and evidence integrity |
| HTTP / WebSocket | Network and protocol mediation |
| MCP / A2A | Agent communication inspection |
| Docker | Container deployment |
| Kubernetes | Orchestrated deployment |
| GitHub Actions | Continuous integration and security assurance |

---

## Design Principles

Watchman's engineering is guided by several principles:

**1. Security boundaries must be explicit.**

A control only protects the paths it actually mediates.

**2. Detection and enforcement must be distinguishable.**

A security finding is not automatically an enforced security decision.

**3. Critical protections must not depend on operator convenience.**

Immutable safety-floor controls must remain protected from ordinary policy downgrades.

**4. Evidence must be independently verifiable.**

Security decisions should leave records that can be inspected and cryptographically checked.

**5. Resource limits are security controls.**

Inspection must remain bounded under hostile or excessive workloads.

**6. Platform guarantees must be honest.**

Unsupported isolation mechanisms must be reported rather than silently presented as active.

**7. Security claims must have supporting evidence.**

Implementation, tests, CI validation and production deployment are separate claims.

---

## License and Attribution

Watchman is distributed under the **Apache License 2.0**.

See:

- [LICENSE](LICENSE)
- [NOTICE](NOTICE)

Watchman is an independently developed security boundary for AI agents and maintains its own architecture, codebase, branding, and security components. Third-party attribution and licensing notices are in `NOTICE`.

No non-Apache-licensed enterprise components are included as Watchman dependencies or product features.

---

## Acknowledgements

Building security infrastructure for AI agents requires learning from the wider open-source security community.

Watchman acknowledges the work of developers, researchers and maintainers working on agent security, network security, application security, protocol safety and cryptographic verification.

Contributions, security research, technical feedback and responsible vulnerability reports are welcome.

---

<div align="center">

# WATCHMAN

### Make the agent boundary a security boundary.

**Inspect what agents interact with.  
Enforce what agents are allowed to do.  
Contain what goes wrong.  
Verify what happened.**

[Repository](https://github.com/Sourojitbanerjee/WatchmanAI) · [Documentation](docs/) · [Security Reports](docs/security/)

*Built with Go. Designed for security-conscious AI infrastructure.*

</div>
