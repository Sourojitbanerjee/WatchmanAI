# OWASP Agentic AI Security Mapping (WatchmanAI)

This mapping honestly aligns WatchmanAI capabilities to the OWASP Top 10 for Agentic Applications and flags gaps explicitly. No unverified certification or complete host-compromise protection is claimed.

| ID | Risk | Watchman Coverage | Controls | Honest Boundary / Gap |
|---|---|---|---|---|
| ASI01 | Agent Goal Hijack | Partial | Prompt-injection normalization + response scanning (`internal/scanner`), MCP control-file write protection (`internal/mcp/policy/control_files.go`), taint/chain tracking | Heuristic wording rules cannot guarantee detection of novel indirect injections |
| ASI02 | Tool Misuse & Exploitation | Strong | Deterministic `mcp_tool_policy`, shell obfuscation normalization, JSON key/depth validation, control-file protection, `REQUIRE_APPROVAL` single-use tokens | Shell command semantics are pattern-checked unless isolated by OS sandbox |
| ASI03 | Identity & Privilege Abuse | Strong | Named RBAC principals (`viewer`/`operator`/`approver`/`admin`), dual-control approvals, HMAC-authenticated state, redacted logs/receipts | No built-in OIDC/SPIFFE workload-identity issuer today |
| ASI04 | Supply Chain Compromise | Strong | `watchman skill-scan`, `watchman mcp integrity` SHA-256 + Ed25519 manifests, `tools/list` drift baselines, signed rule bundles | Remote server binary attestation requires operator-managed trusted keys |
| ASI05 | Unexpected Code Execution | Partial | Supervised `watchman exec` (`pgroup`, `pdeathsig`, pre-exec `rlimits`, env sanitization, macOS Seatbelt / Linux `CLONE_NEWNET` opt-in) | Landlock/seccomp kernel confinement not yet applied on Linux |
| ASI06 | Memory & Context Poisoning | Partial | `watchman scan` invisible/bidi/tag Unicode detection, `watchman git scan-diff`, `control_file_guard` blocking writes to `CLAUDE.md`/`AGENTS.md`/`SKILL.md` | Does not verify semantic truthfulness of external RAG corpora |
| ASI07 | Insecure Inter-Agent Comms | Partial | A2A message scanning and Agent Card drift detection (`internal/mcp/a2a.go`) | No cryptographic A2A Agent Card signing or federated SPIFFE envelope verification yet |
| ASI08 | Cascading Failures | Strong | Runtime concurrency caps, bounded body/stream windows, `ConnRegistry` kill-switch teardown, strict `egress_proxy` no-direct-fallback | Process-local rate limits reset on restart |
| ASI09 | Human-Agent Trust Exploitation | Partial | `watchman explain`, `X-Watchman-Block-Reason`, `X-Watchman-Inspection-Scope`, `watchman doctor` configured-vs-enforceable diagnostics | Operator approval fatigue remains a deployment concern |
| ASI10 | Rogue Agents | Strong | Global/agent/session kill switches, bounded containment tiers, Ed25519 action receipts (v2) + DSSE/in-toto v1 envelopes + offline `watchman-verifier` | Direct unproxied sockets require `network_mode: deny`, firewall, or Kubernetes NetworkPolicy |
