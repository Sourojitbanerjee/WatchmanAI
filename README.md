# Watchman

**Watchman** is an Apache License 2.0 AI-agent security firewall that mediates agent network and tool traffic, enforces security policies, and produces verifiable evidence of security decisions.

> **Project Status — Phase 2 Complete (Detection Engine)**
> Phases 1 and 2 establish Watchman's CLI/configuration foundation and its complete offline/programmatic detection engine: URL/SSRF/DNS-rebind inspection, multi-layer decoding, DLP/checksum/env/file/seed/canary leak scanning, prompt-injection and Zalgo stego response inspection, agent-context invisible Unicode scanning, skill capability/combo/drift scanning, Ed25519 purpose-bound signing, and fail-closed rule bundle verification. Runtime HTTP/CONNECT/MCP proxy mediation, OS sandboxing, kill switch enforcement, and flight-recorder receipts belong to Phases 3–5. See [Architecture](docs/architecture.md) and [Security Model](docs/security-model.md).

---

## Quick Start

### Build

```bash
make build
./watchman version
```

### Run Offline Self-Tests & URL/File Checks

```bash
./watchman presets
./watchman generate config --preset balanced -o watchman.yaml
./watchman check --config watchman.yaml --url https://example.com
./watchman test --config watchman.yaml
./watchman scan .
./watchman skill-scan
./watchman explain http://169.254.169.254/latest/meta-data/
```

---

## Implemented Capabilities

### Phase 1 — Foundation & Configuration (`cmd/watchman`, `internal/config`, `internal/securefile`, `internal/atomicfile`, `internal/secperm`)
- Strict single-document YAML loading (`KnownFields(true)`) with non-finite float rejection, fail-closed security booleans, traversal checks, and deterministic `CanonicalPolicyHash()`.
- Cross-platform `secperm`, `securefile` (bounded nonblocking `O_NOFOLLOW` + `os.SameFile`), and `atomicfile` primitives.

### Phase 2 — Detection Engine (`internal/scanner`, `internal/normalize`, `internal/destination`, `internal/seedprotect`, `internal/filescan`, `internal/skillscan`, `internal/signing`, `internal/rules`, `internal/jsonscan`)
- **16-Stage URL Security Pipeline**: length cap, CRLF header-injection detection, URL input normalization & scheme allowlist (`http`/`https`, `ws`/`wss` on WS paths), path traversal defense, strict allowlist & blocklist, alternate IP/IPv6 SSRF literal floor (dotless integer, hex, octal, short `inet_aton`, NAT64/6to4/Teredo/IPv4-compat), AWS SigV4 carve-out, immutable core + configurable URL DLP, path/query/subdomain Shannon entropy + exclusions, nested URL inspection, DNS-resolved SSRF defense with dial-time rebind snapshot validation (`ValidateDialTarget`), sliding-window rate limiter & single-use CONNECT `RateReservation`, and per-domain `DataBudget`.
- **Multi-Layer Decoding & DLP**: bounded 2-phase BFS fixpoint decode across Base64, Base32, Hex, URL encoding, HTML entities, Unicode Tags (`U+E0000..U+E007F`), UTF-16, JSON unicode/control escapes, character codes, quoted-printable, plus per-view `seen`/`seenClean` segment deduplication, JSON string extraction, adjacent hex reassembly, BIP-39 2048-word seed-phrase checksum verification, 6 checksum validators (`luhn`, `mod97`, `aba`, `wif`, `dea`, `npi`), environment & secrets-file matching (`LoadSecretsFile`), and tripwire canary tokens.
- **Prompt Injection & Zalgo Response Inspection**: raw, Unicode-normalized (`NFKC` + cross-script confusables), invisible-spaced, vowel-folded, recursive whole-string & per-segment decoded views, multi-pass `strip` action with recursive re-verification, and Zalgo combining-mark steganography scoring.
- **At-Rest Supply-Chain Scanners**:
  - `watchman scan` (`internal/filescan`): bidi controls, Unicode Tags, zero-width splitters, control characters, UTF-16/binary refusal for agent context files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `SOUL.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`).
  - `watchman skill-scan` (`internal/skillscan`): CommonMark fenced code-block scoping, referenced script containment (`os.SameFile`), direct & co-occurring dangerous combos, lock baselines (`watchman-skill-lock.yaml`), allowlists, and embedded secret/prompt-injection inspection.
- **Cryptographic Signing & Deny-Only Rule Bundles (`internal/signing`, `internal/rules`, `internal/jsonscan`)**:
  - Purpose-bound Ed25519 keys (`watchman-ed25519-public-v1` / `JSON`), detached `.sig` verification, canonical JSON duplicate/case-alias prevention, fail-closed signature verification, deny-only `exempt_domains` rejection, `min_watchman` & `required_features` checks, monotonic version & format rollback prevention, and atomic transaction redo recovery.

---

## Documentation

- [Architecture & Reference Analysis](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [CLI Reference](docs/cli.md)
- [Security Model & Scope](docs/security-model.md)

---

## Licensing & Attribution

Watchman is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

Watchman is inspired by the open-source core architecture of [Pipelock](https://github.com/pipelab-org/pipelock) (Apache License 2.0) and contains **no code** from Pipelock's Elastic License 2.0 (ELv2) enterprise modules.
