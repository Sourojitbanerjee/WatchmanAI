Watchman

A security boundary for AI agents.

Watchman is an open-source security project designed to help protect AI agents from malicious inputs, unsafe tool interactions, prompt injection, sensitive data exposure, and untrusted network destinations.

As AI agents become more capable and gain access to external tools, APIs, files, and services, securing the boundary between an agent and the outside world becomes increasingly important.

Watchman aims to provide that boundary through traffic inspection, security policies, detection mechanisms, and controlled execution.

What Watchman Does

Watchman is being developed around several core security capabilities:

- Network Security: Inspect destinations and identify potentially unsafe network requests, including SSRF risks.
- Data Loss Prevention: Detect exposed credentials, API keys, tokens, and other sensitive information.
- Prompt Injection Detection: Identify suspicious instructions and potentially malicious content in agent inputs and responses.
- MCP Security: Inspect interactions between AI agents and Model Context Protocol servers.
- Tool Security: Analyze tool definitions, arguments, and responses for potentially malicious behavior.
- File & Skill Scanning: Inspect agent instructions, skill definitions, and files for security risks.
- Policy Enforcement: Apply configurable security rules to agent interactions.
- Security Evidence: Develop verifiable records of security decisions and relevant events.

Why Watchman?

AI agents are increasingly connected to systems that were never designed to trust autonomous software.

A compromised instruction, malicious tool description, exposed credential, or unsafe network request can create risks beyond the agent itself.

Watchman is being built to make these interactions more visible, inspectable, and controllable.

The goal is straightforward: give developers a practical security layer between their AI agents and the resources they interact with.

Project Status

Watchman is under active development.

The configuration foundation, detection engine, Phase 3 MCP/network runtime mediation proxy, Phase 4 enforcement & isolation boundary (unified decision precedence, multi-scope kill switch, bounded per-session/per-agent runtime containment, single-use bound approvals, authenticated admin API, and supervised subprocess/OS isolation), and Phase 5 verifiable evidence infrastructure (canonical Ed25519-signed receipts, tamper-evident hash-chained flight recorder, offline independent verification, and structured JSON/JSONL audit exports) are implemented.

Release automation and deployment hardening (Phase 6) remain planned. See [docs/architecture.md](docs/architecture.md), [docs/security-model.md](docs/security-model.md), [docs/evidence-architecture.md](docs/evidence-architecture.md), [docs/evidence-format.md](docs/evidence-format.md), [docs/evidence-verification.md](docs/evidence-verification.md), and [docs/flight-recorder.md](docs/flight-recorder.md) for implementation scope, Go 1.26 toolchain details, and platform-specific guarantees.

Technology

- Go
- YAML-based configuration
- Ed25519 cryptographic signatures
- Modular security scanning
- Cross-platform build support

License

Watchman is released under the Apache License 2.0.

See "LICENSE" (LICENSE) and "NOTICE" (NOTICE) for licensing and attribution information.

Contributing

Contributions, bug reports, security feedback, and ideas are welcome.

If you find a security issue, please avoid publishing sensitive exploit details in a public issue. Use an appropriate private disclosure channel.

---

Watchman — security between AI agents and the outside world.
