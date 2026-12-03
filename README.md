# Watchman

**Watchman** is an Apache License 2.0 AI-agent security firewall that mediates agent network and tool traffic, enforces security policies, and produces verifiable evidence of security decisions.

> **Project Status — Phase 1 Complete (Foundation & Watchman Identity)**
> Phase 1 establishes the Watchman CLI foundation, strict configuration schema/validation/canonical hashing, built-in security presets, and race-resistant filesystem primitives. Network/proxy mediation, detection scanners, MCP proxying, OS sandboxing, and cryptographic receipt generation are scheduled for Phases 2–5. See [Architecture](docs/architecture.md) and [Security Model](docs/security-model.md) for current boundaries.

---

## Quick Start

### Build

```bash
make build
./watchman version
```

### Inspect Built-in Presets

```bash
./watchman presets
```

### Generate and Validate a Configuration

```bash
./watchman generate config --preset balanced -o watchman.yaml
./watchman check --config watchman.yaml
```

---

## Implemented in Phase 1

- **Watchman CLI (`cmd/watchman`, `internal/cli`)**:
  - `watchman version` — build and version metadata
  - `watchman presets` — inspect the 7 built-in security presets (`strict`, `balanced`, `audit`, `claude-code`, `cursor`, `generic-agent`, `hostile-model`)
  - `watchman generate config` — generate `0600` Watchman YAML configuration files atomically
  - `watchman check` — strict single-document YAML validation, canonical policy hashing, security warnings, and JSON diagnostics
- **Configuration & Policy Engine (`internal/config`, `configs/`)**:
  - Strict decoding (`KnownFields(true)`) rejecting typos and multi-document YAML smuggling
  - Fail-closed security boolean defaulting (omitted and `null` default to secure values)
  - Path traversal protection and relative path resolution
  - Deterministic SHA-256 `CanonicalPolicyHash()`
- **Secure Filesystem Primitives (`internal/secperm`, `internal/securefile`, `internal/atomicfile`)**:
  - Cross-platform mode permission enforcement (`secperm`)
  - Bounded, nonblocking, symlink-contained `O_NOFOLLOW` file reads with `os.SameFile` TOCTOU verification (`securefile`)
  - Crash-safe `fsync` + atomic rename / exclusive link writes (`atomicfile`)

---

## Documentation

- [Architecture & Reference Analysis](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [CLI Reference](docs/cli.md)
- [Security Model & Phase 1 Scope](docs/security-model.md)

---

## Licensing & Attribution

Watchman is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

Watchman is inspired by the open-source core architecture of [Pipelock](https://github.com/pipelab-org/pipelock) (Apache License 2.0) and contains **no code** from Pipelock's Elastic License 2.0 (ELv2) enterprise modules.
