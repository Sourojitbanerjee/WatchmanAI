<div align="center">

# WatchmanAI

**Open-source firewall for AI agents.**

Block leaked API keys, cloud SSRF, prompt injection, and risky MCP tool calls between your AI tools and the web—in one small Go binary with offline-verifiable signed receipts.

[![Release](https://img.shields.io/badge/release-v0.2.0-f5f5f5?style=flat-square&labelColor=09090b)](https://github.com/Sourojitbanerjee/WatchmanAI/releases/tag/v0.2.0)
[![Go](https://img.shields.io/badge/Go-1.26-f5f5f5?style=flat-square&labelColor=09090b)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-f5f5f5?style=flat-square&labelColor=09090b)](LICENSE)
[![Direct Deps](https://img.shields.io/badge/direct%20deps-5-f5f5f5?style=flat-square&labelColor=09090b)](go.mod)

[Quick Start](#quick-start) · [Capabilities](#what-it-does) · [CLI](#core-commands) · [Boundaries](#known-boundaries) · [Docs](docs/)

</div>

---

## Why WatchmanAI

AI coding assistants and autonomous agents read untrusted pages, call MCP tools, and handle local secrets. Traditional firewalls do not inspect agent traffic, decode obfuscated payloads, or gate individual tool calls.

WatchmanAI sits between Claude Code, Cursor, VS Code, Windsurf, MCP servers, or Python agents and the network:

```text
Agent / CLI / MCP  ──▶  WatchmanAI (Decode · Scan · Policy · Pin DNS)  ──▶  API / Tool
                                         │
                                         ▼
                        Signed receipt (Ed25519 + SLH-DSA · Merkle)
```

Every feature—including post-quantum signing, sandboxing, and evidence verification—ships under **Apache-2.0** with zero split license or SaaS account.

## Quick Start

### Install

```bash
# Go 1.26+
go install github.com/Sourojitbanerjee/WatchmanAI/cmd/watchman@v0.2.0

# Or build from source
git clone https://github.com/Sourojitbanerjee/WatchmanAI.git
cd WatchmanAI
go build -trimpath -o watchman ./cmd/watchman
```

Prebuilt Linux, macOS, and Windows archives (with SHA-256 checksums and CycloneDX SBOMs) are on the [v0.2.0 release page](https://github.com/Sourojitbanerjee/WatchmanAI/releases/tag/v0.2.0).

### Protect an agent immediately

```bash
# Wrap Claude Code with Linux Landlock + seccomp isolation
watchman wrap --landlock --seccomp --workspace . -- claude

# Or run the local HTTP / WebSocket proxy with a starter preset
mkdir -p ~/.watchman
cp configs/balanced.yaml ~/.watchman/watchman.yaml
watchman check --config ~/.watchman/watchman.yaml
watchman run --config ~/.watchman/watchman.yaml --forward --ws
```

### Verify it works

```bash
watchman doctor --strict
watchman test --config ~/.watchman/watchman.yaml
go run ./cmd/watchman-bench    # offline benchmark: 37/37 blocked, 0/13 false positives, 14 µs p50
```

Want to see `ALLOW`, `WARN`, `BLOCK`, and tamper detection end to end? Run `./examples/demo/run.sh` (see [examples/demo/README.md](examples/demo/README.md)).

## What It Does

| Area | Built-in capability |
| --- | --- |
| **Network & SSRF** | Forward HTTP proxy, `CONNECT`, opt-in TLS MITM, WebSocket, SSE, IANA IP checks, pinned DNS dialing, and redirect hop guards. |
| **Secret & payload defense** | DLP secret/entropy/canary scanning, prompt-injection checks, multi-round decoding (URL, base64, hex, Unicode tags), and bounded peeling of `gzip`/`zlib`/`bzip2`/`zip`/`tar` (fails closed on `zstd`, `xz`, `7z`, `rar`, `lz4`, and encrypted ZIPs). |
| **MCP & A2A** | Bidirectional mediation over stdio, Streamable HTTP/SSE, and WebSocket, control-file write guards, tool-drift baselines, and a rate-limited `POST /api/v1/scan` API. |
| **Policy & containment** | `ALLOW`, `WARN`, `BLOCK`, `REQUIRE_APPROVAL`, single-use human approvals, kill switches, loop/spending caps, and immutable safety-floor rules. |
| **OS isolation** | Opt-in Linux Landlock (ABI v1–v4), seccomp-BPF, `CLONE_NEWNET`, macOS Seatbelt, and Windows JobObjects. |
| **Verifiable evidence** | Redacted receipts, hybrid RFC 9180 HPKE (`ML-KEM` + `X25519`/`P-384`), dual `Ed25519` + pure-Go `SLH-DSA-SHAKE-128f` signatures, RFC 9162 dual-hash Merkle proofs, CLI & WASM offline verifiers. |
| **Operations** | Prometheus `/metrics`, OpenTelemetry OTLP/HTTP JSON, Syslog, Splunk HEC, Elastic, Docker, Compose, Kubernetes, and Helm chart (`deploy/helm/watchman`). |

## Core Commands

| Command | Purpose |
| --- | --- |
| `watchman wrap` | Launch an agent with proxy settings and optional OS sandboxing |
| `watchman run` | Start the HTTP/CONNECT/WebSocket/SSE mediation proxy |
| `watchman mcp proxy` | Mediate MCP stdio, Streamable HTTP, or WebSocket traffic |
| `watchman scan` / `skill-scan` | Inspect local files, skills, and instruction docs |
| `watchman check` / `test` / `doctor` | Validate config, run deterministic vectors, and audit host posture |
| `watchman approve` / `killswitch` | Manage single-use approvals and emergency stops |
| `watchman pq` | Hybrid post-quantum key and signature operations |
| `watchman evidence` | Inspect, export, serve (read-only), and Merkle-verify audit logs |

Full syntax: [docs/cli.md](docs/cli.md) · Configuration presets (`balanced`, `strict`, `audit`, `claude-code`, `cursor`, `generic-agent`, `hostile-model`): [docs/configuration.md](docs/configuration.md).

## Known Boundaries

WatchmanAI documents its limits upfront instead of hiding them:

- **Direct child sockets (`R-01`):** Default `sandbox.network_mode` is `inherit`. Enable `deny`, `--landlock --seccomp` (Linux), Seatbelt (macOS), a host firewall, or a Kubernetes `NetworkPolicy` to block bypasses.
- **Opaque HTTPS (`R-02`):** `tls_interception.enabled` is `false` by default; `CONNECT` tunnels expose destination and SNI only unless TLS interception is enabled.
- **Detection limits:** Pattern- and heuristic-based DLP and prompt-injection checks reduce risk; they cannot guarantee catching every novel or paraphrased payload.
- **Crypto & audit status:** Pure-Go `SLH-DSA-SHAKE-128f` passes round-trip and tamper tests, but external NIST ACVP validation and an independent third-party security audit are still pending.
- **Platform notes:** Windows uses NTFS ACLs instead of POSIX modes; `js/wasm` cannot spawn subprocesses. See [docs/known-limitations.md](docs/known-limitations.md) for the full 27-path egress registry and platform matrix.

## Deployment

- **Docker:** `docker build -t watchman:0.2.0 .` (non-root `65532:65532`, read-only friendly) — [docs/deployment-docker.md](docs/deployment-docker.md)
- **Kubernetes / Helm:** `kubectl kustomize deploy/kubernetes/` or `deploy/helm/watchman` — [docs/deployment-kubernetes.md](docs/deployment-kubernetes.md)

## Development

```bash
go test -race -count=1 ./...
make vet staticcheck
make security-assurance
```

Contributions are welcome under [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Please report vulnerabilities privately per [SECURITY.md](SECURITY.md)—do not open public issues with exploit details.

## Documentation

[Installation](docs/installation.md) · [Quick Start](docs/quick-start.md) · [Architecture](docs/architecture.md) · [Cryptography](docs/cryptography.md) · [MCP Integration](docs/mcp-integration.md) · [Security Model](docs/security-model.md) · [Troubleshooting](docs/troubleshooting.md) · [Full Docs](docs/)

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
