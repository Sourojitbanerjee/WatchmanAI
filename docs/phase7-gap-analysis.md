# Watchman Phase 7 Gap Analysis vs. Pipelock Community

**Date:** 2026-12-15
**Baseline Watchman Commit:** `4133088` (Phases 1–6 implemented; Apache-2.0)
**Reference Snapshot Inspected:** Local Pipelock Community archive structure (`~/Downloads/pipelock-main.zip`), strictly excluding `enterprise/`, `cmd/license-service/`, and proprietary ELv2 components.
**Audit Scope:** Read-only code audit of `cmd/`, `internal/`, `configs/`, `deploy/`, `.github/`, `scripts/`, and `docs/` with zero application-code modifications.

---

## Classification Key

- **IMPLEMENTED**: Capability exists cleanly across core logic, runtime enforcement, CLI/config, tests, and docs with no structural security gaps blocking parity.
- **PARTIALLY IMPLEMENTED**: Core primitives or schemas exist, but critical attack surfaces, cross-boundary wiring, persistence, or policy controls are incomplete.
- **MISSING**: No working implementation exists in Watchman despite being part of Stage 7A–7I parity objectives.
- **NEEDS SECURITY REVIEW**: Existing behavior has potential bypasses or subtle failure-mode edge cases requiring targeted hardening before relying on it.
- **NOT APPLICABLE**: Pipelock Enterprise / ELv2 or license-gated functionality excluded by Watchman's Apache-2.0 scope.

---

## 1. Stage 7A — Advanced DLP & Content Inspection

### 1.1 Credential, API Key, Cloud Secret, DB Connection String, & Private Key Detection
- **Status:** `IMPLEMENTED`
- **Existing Watchman Implementation:** Built-in pattern set (`defaultDLPPatternSet` + immutable `coreDLPPatternSet`) in [dlp_patterns.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/config/dlp_patterns.go), compiled and scanned via [dlp_text.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/scanner/dlp_text.go), backed by [validators.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/scanner/validators.go) and [env_secrets.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/scanner/env_secrets.go).
- **Pipelock Community Capability:** Built-in DLP registry + validator-backed secret detection + keyword window scoping.
- **Missing Functionality:** Connection strings without URL userinfo syntax (e.g., ADO.NET / ODBC `Password=...;Server=...`), SSH/Age/PEM private key edge variants without canonical ASCII headers, and broader SaaS/AI provider prefixes (e.g., Stripe restricted keys/Cloudflare/Linear/Resend coverage completeness check).
- **Security Implications:** Lower risk; existing immutable core patterns (`AWS`, `GitHub`, `GitLab`, `Slack`, `Private Key`, `GCP Service Account`) cannot be weakened by config. False-negative gaps mainly affect non-URL DB DSNs and newer provider tokens.
- **Proposed Independent Implementation:** Expand `defaultDLPPatternSet` carefully with strict boundary/prefix anchors and optional validators inside `internal/config/dlp_patterns.go` + `internal/scanner/validators.go` without weakening regex linear-time safety (`regexp`/RE2).
- **Dependencies:** `internal/config`, `internal/scanner`, `internal/finding`.
- **Required Tests:** Regression fixtures + benign non-secret false-positive tests in `internal/scanner/dlp_test.go`.
- **Acceptance Criteria:** New token/DSN classes block/redact in raw and decoded views with zero false positives on Watchman benign test corpus.

### 1.2 BIP-39 Seed Phrase & Financial Checksum Validation
- **Status:** `IMPLEMENTED`
- **Existing Watchman Implementation:** `internal/seedprotect/detector.go` (`DetectSpans`, `wordlist.go`, `english.txt`) scans 12/15/18/21/24-word mnemonics across separators/boundaries with SHA-256 BIP-39 checksum verification; `internal/scanner/validators.go` validates Luhn PANs (filtering public test PANs), Mod97 IBANs, ABA routing, WIF, DEA, NPI.
- **Pipelock Community Capability:** `internal/seedprotect` and `internal/carddlp`.
- **Missing Functionality:** Cardholder DLP spans across fragmented JSON values / multi-part text (`carddlp`-style structural candidate proximity matching) and SSN/financial keyword contextual disambiguation to limit numeric false positives.
- **Security Implications:** Bare numeric PAN regexes (`\b(?:\d[ -]*?){13,19}\b`) can match timestamps/trace IDs unless Luhn + keyword/context tuning keeps precision high; BIP-39 works well across plain and decoded text.
- **Proposed Independent Implementation:** Add optional financial keyword-window disambiguation helpers inside `internal/scanner/validators.go` and fragmented/adjacent candidate assembly in `internal/scanner/dlp_text.go`.
- **Dependencies:** `internal/scanner`, `internal/config`.
- **Required Tests:** Valid/invalid checksum cards across separators vs. trace IDs/timestamps, seed phrase across Unicode/Base64.
- **Acceptance Criteria:** High-precision financial detection with zero false positives on synthetic telemetry IDs/timestamps.

### 1.3 Cryptocurrency Public Address Protection
- **Status:** `MISSING`
- **Existing Watchman Implementation:** Only *private keys* (`Bitcoin WIF`, `xprv`, `Ethereum 0x...` private keys) are in [dlp_patterns.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/config/dlp_patterns.go). No public address detector or address-substitution policy exists.
- **Pipelock Community Capability:** `internal/addressprotect` (`base58.go`, `bech32.go`, `chains.go`, `checker.go`, `compare.go`).
- **Missing Functionality:** Base58Check (`BTC P2PKH/P2SH`), Bech32/Bech32m (`bc1...`), EIP-55 `Ethereum 0x` checksummed addresses, and Solana Base58 detection, plus outbound/response address substitution / unallowlisted destination crypto address policies.
- **Security Implications:** Prompt injection or compromised MCP tool results can rewrite payment/wallet destination addresses silently without exfiltrating a private key.
- **Proposed Independent Implementation:** Create `internal/addressprotect` (checksum validators for Bech32/Bech32m, Base58Check, ETH EIP-55, SOL Base58 + comparison against response/session seen addresses or allowlist), wired via opt-in `crypto_address_protection` config into `scanner` / `proxy` / `mcp`.
- **Dependencies:** `internal/config`, `internal/finding`, `internal/scanner`, `internal/mcp`, `internal/proxy`.
- **Required Tests:** Unit checksum tests (valid vs. 1-bit mutated Bech32/Base58Check/ETH), address-substitution simulation in MCP/HTTP responses, fuzz target `FuzzAddressProtect`.
- **Acceptance Criteria:** Detects checksum-valid BTC/ETH/SOL addresses and blocks unauthorized substitution or unallowlisted address egress while allowing benign hex IDs.

### 1.4 Content-Level High-Entropy Secret Detection
- **Status:** `PARTIALLY IMPLEMENTED` (`NEEDS SECURITY REVIEW`)
- **Existing Watchman Implementation:** URL subdomain/path/query entropy (`CalculateSubdomainEntropy`, `ShannonEntropy`) lives in [entropy.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/scanner/entropy.go); HTTP body entropy exists inline in [pipeline.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/proxy/pipeline.go#L215-L240) using `strings.Fields(joined)` against `ContentEntropyThreshold`.
- **Pipelock Community Capability:** Dedicated `internal/contententropy` scanner across bodies, headers, and MCP tool arguments/results with charset/UUID/hash/URL-slug false-positive guards.
- **Missing Functionality:**
  1. **Bypass risk in JSON/structured text:** `strings.Fields` does not split on `=`, `:`, `"`, `'`, or `,` when adjacent to base64/hex tokens (`{"secret":"<token>"}` stays merged with quotes/keys, lowering or skewing entropy).
  2. **Boundary gap:** Content entropy only runs in `proxy/pipeline.go` (HTTP bodies); it is absent from `mcp.Inspector` (tool calls and tool results) and `internal/scanner.ScanTextForDLP`.
  3. **False-positive controls:** Lacks UUID, Git SHA/digest (`sha256:...`), CSS/SVG asset, and English prose entropy filtering.
- **Security Implications:** High-entropy unknown API keys (not yet in static regexes) pass unchecked through MCP `tools/call` arguments and JSON key/value assignments.
- **Proposed Independent Implementation:** Extract bounded token-splitting content entropy analysis into `internal/scanner/content_entropy.go` with assignment/JSON delimiter tokenization, digest/UUID/URL-path exemption heuristics, and wire into both `proxy/pipeline.go` and `mcp.Inspector` under config policy.
- **Dependencies:** `internal/scanner`, `internal/config`, `internal/proxy`, `internal/mcp`.
- **Required Tests:** Tokenized JSON/header/env-assignment secrets, UUID/SHA-256 non-trigger tests, MCP tool-call high-entropy tests, benchmarks.
- **Acceptance Criteria:** Detects unstructured/unrecognized high-entropy secrets across HTTP + MCP without regressing benchmark latency or alerting on SHA-256 digests/UUIDs.

### 1.5 Multi-Pass Normalization, Recursive Decoding, Cross-Fragment & Large Payload Handling
- **Status:** `PARTIALLY IMPLEMENTED`
- **Existing Watchman Implementation:** `internal/normalize` (`ForDLP`, `ForMatching`, `ForMatchingSpaced`, `FoldVowels`, `StripZeroWidth`, NFKC, Unicode Tags), `internal/scanner/decode.go` (Base64/Base32/Hex/URL/HTML/Unicode Tags/UTF-16/JSON escapes/QP/char-codes with 4096-candidate / 8 MiB / 16-round caps + `InspectionIncomplete`), `internal/scanner/dlp_text.go` (`decodeSplitHexRuns`, `seen`/`seenClean` segment deduplication), `internal/mcp/jsonrpc` (`ExtractFields`).
- **Pipelock Community Capability:** Recursive decode, `NormalizeForDLP`, cross-fragment reassembly across split chunks/JSON values.
- **Missing Functionality:** Non-hex split secret reassembly (e.g., credential split across consecutive JSON strings `["sk-ant-", "api03-..."]` or concatenated key/value assignments) and deterministic streaming/windowed inspection for payloads exceeding single-buffer `maxBody`/`max_scan_bytes`.
- **Security Implications:** Secrets deliberately split across adjacent array elements in JSON tool calls or large bodies above `maxBodyBytes` currently either fail size check or bypass token assembly unless hex-encoded.
- **Proposed Independent Implementation:** Add bounded cross-element string-window joining inside `jsonrpc.ExtractFields` / `scanner.ScanTextForDLP` (adjacent short JSON array/string siblings within byte budget) and bounded sliding-window scanner for large streaming payloads in Stage 7B.
- **Dependencies:** `internal/scanner`, `internal/mcp/jsonrpc`, `internal/proxy`.
- **Required Tests:** Split-string JSON array exfiltration tests (`["AKIA...", "..."]`), decode-budget exhaustion tests, large-JSON benchmarks ensuring no regression vs. Phase 2 baselines.
- **Acceptance Criteria:** Detects split secrets across adjacent JSON strings while keeping memory/CPU O(N) bounded within `maxBytes`.

---

## 2. Stage 7B — Response & Streaming Security

### 2.1 Prompt-Injection & Normalization on Buffered HTTP/MCP Responses
- **Status:** `IMPLEMENTED`
- **Existing Watchman Implementation:** `internal/scanner/prompt_response.go` (`ScanResponseWithSuppress`), `internal/proxy/pipeline.go` (`InspectHTTPResponse`), `internal/shield`, `internal/responseencoding`, `internal/mcp/inspect.go` (`InspectResponse`).
- **Pipelock Community Capability:** Buffered response injection scanning + decompression + HTML trap extraction.
- **Missing Functionality:** See streaming/SSE/large-JSON items below.
- **Security Implications:** Covered cleanly for buffered responses up to `MaxScanBytes`.

### 2.2 HTTP Proxy SSE Streaming, Cross-Event Rolling Windows, Large JSON, & Streaming Redaction
- **Status:** `MISSING` (`NEEDS SECURITY REVIEW` for chunk bypasses)
- **Existing Watchman Implementation:**
  - `internal/httpstream/stream.go` copies bounded bytes cleanly and classifies `Incomplete` vs `Cancelled`.
  - `internal/mcp/transport/sse.go` (`SSEReader`) reads individual SSE events cleanly up to `MaxLineSize` and rejects truncated mid-event EOFs (`ErrIncompleteResponse`).
  - `internal/mcp/proxy_http.go` (`relaySSEResponse`) calls `InspectResponse` per **single** SSE event.
  - `internal/proxy/pipeline.go` (`InspectHTTPResponse`) reads the entire body (`io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))`), so **non-MCP HTTP `/fetch` and Forward Proxy `text/event-stream` responses cannot stream cleanly** and fail on `ResponseSize` for long streams!
- **Pipelock Community Capability:** Streaming HTTP/SSE mediation, rolling overlap window across adjacent SSE chunks/events, bounded streaming redaction/holdback.
- **Missing Functionality:**
  1. General HTTP `text/event-stream` SSE incremental relay in `internal/proxy`.
  2. **Rolling cross-event inspection window** across both HTTP SSE and MCP SSE (`relaySSEResponse` / HTTP SSE): splitting `"Ignore all "` in event 1 and `"previous instructions"` in event 2, or splitting a credential across consecutive chunks/events, currently bypasses single-event scanning!
  3. **Safe streaming holdback redaction:** Holding back a small overlap tail (`N` bytes, e.g., 256–512 bytes) before flushing clean chunks downstream when `action: strip/redact` is active, without buffering the full response in memory.
  4. **Incremental JSON string scanning** for oversized JSON responses within fixed memory rather than rejecting or scanning unstructured raw bytes.
- **Security Implications:** High-value bypass vector: malicious upstream model/API/MCP servers or compromised RAG sources commonly emit SSE tokens one word/token per `data:` event (LLM streaming tokens!), naturally splitting secrets and prompt injections across multiple SSE events.
- **Proposed Independent Implementation:** Implement a bounded `internal/httpstream` (or `internal/scanner` + `internal/httpstream`) rolling overlap scanner (`RollingScanner` / `SSESecurityStream` with configurable window bytes, lookback holdback buffer for optional streaming redaction, hard total-byte/event-count ceilings, cancellation + idle timeouts, and documented detection horizon limit equal to rolling window size). Wire into both `mcp.HTTPHandler.relaySSEResponse` and `proxy` HTTP `text/event-stream` responses.
- **Dependencies:** `internal/httpstream`, `internal/mcp/transport`, `internal/mcp`, `internal/proxy`, `internal/scanner`, `internal/config`.
- **Required Tests:** Multi-event split prompt injection across LLM-style 1-word-per-SSE-event streams, split API key across chunks, truncated SSE stream fail-closed test, streaming cancellation/backpressure race test, rolling redaction safety test.
- **Acceptance Criteria:** Token-by-token split injections and credentials across consecutive SSE/stream events trigger block/redact while streaming completes within fixed memory cap; unavoidable lookback-horizon limits are documented explicitly.

---

## 3. Stage 7C — MCP Security & Tool-Call Intelligence

### 3.1 Tool Poisoning, Annotation Mismatch, Drift & Rule Bundles
- **Status:** `PARTIALLY IMPLEMENTED`
- **Existing Watchman Implementation:** `internal/mcp/tools/tools.go` checks XML/tag directives, shadowing, concealment, credential handover, Unicode/Tags, misleading `readOnlyHint` annotations, rule-bundle `ToolPoison` rules, and in-memory `ToolBaseline` rug-pull drift detection (`NewToolWithhold` / `detect_drift`).
- **Pipelock Community Capability:** `internal/mcp` tool scanning, schema inspection, persistent baselines, chain & session analysis, server trust verification.
- **Missing Functionality:**
  1. **Schema manipulation inspection:** Deep checks on `inputSchema` / `outputSchema` beyond generic string extraction (e.g., hidden default values containing commands/URLs/credentials, `enum` smuggling, schema broadening drift, external JSON `$schema`/`$ref` SSRF URLs, suspicious optional fields mirroring sensitive internals like `auth_token` or `system_prompt`).
  2. **Persistent / reviewable tool baseline (`quarantine_dir` / lockfile workflow):** `MCPToolPolicy.QuarantineDir` exists in config schema (`schema.go:412`) with **no runtime implementation**! `ToolBaseline` resets on every proxy restart (`NewInspector` allocates a fresh in-memory `NewToolBaseline()`), preventing legitimate tool updates from being reviewed, diffed, and re-approved explicitly across runs.
- **Security Implications:** A malicious MCP server can re-seed a poisoned or widened tool schema after any Watchman restart without triggering drift against a persistent operator-approved baseline.
- **Proposed Independent Implementation:** Add schema-manipulation checks in `internal/mcp/tools`, persist canonical tool definitions/baselines safely (using `atomicfile`/`securefile`/`jsonscan`), and add `watchman mcp baseline {status,diff,approve}` CLI workflow reusing Watchman signing/lock patterns.
- **Dependencies:** `internal/mcp/tools`, `internal/config`, `internal/cli/runtime`, `internal/atomicfile`, `internal/evidence`.
- **Required Tests:** Restart persistence + drift block on modified schema, explicit CLI review/approve flow for legitimate update, `$ref`/default/hidden-param schema poisoning tests.
- **Acceptance Criteria:** Restarting `watchman mcp proxy` detects cross-restart tool definition drift against pinned baseline; operator approval updates baseline cleanly with signed audit evidence.

### 3.2 Tool-Call Chain Analysis, Resource/Prompt Policy, & Server Identity / Trust
- **Status:** `PARTIALLY IMPLEMENTED` (chains/args), `MISSING` (server trust & granular resource/prompt policy)
- **Existing Watchman Implementation:**
  - Tool args & policy: `internal/mcp/policy/policy.go` (shell IFS/octal/hex/escape/brace obfuscation normalization + regex/type/enum matchers).
  - Tool chains: `internal/mcp/chains/chains.go` (`read->exec`, `read->write->network`, `env->network`, lethal trifecta).
  - Session isolation & tracker: `internal/session`, `internal/mcp/tracker.go` (correlates JSON-RPC request/response IDs, enforces `RequireInitialized`, per-session `ToolBaseline` and tool inventory).
- **Missing Functionality:**
  1. **Cross-call taint / value flow in chains:** Detecting when output/secret strings from tool call `A` (or untrusted `resources/read`) flow into arguments of external/network tool call `B` within a session.
  2. **MCP `resources/*` & `prompts/*` granular policy:** Beyond generic JSON/DLP scanning, no explicit resource URI scheme/path allowlist/denylist (`file:///etc/...`, `file://~/.ssh/...`) or prompt-argument template sanitization policy (`mcp_resource_policy`).
  3. **MCP server identity & trust policy:** No server provenance/trust verification (pinning expected MCP server URL/binary SHA-256 hash/command args/TLS SPKI or allowlisted server IDs under `strict`/`balanced` MCP proxy execution).
- **Security Implications:** Unpinned upstream stdio commands (`npx -y ...` or mutable local scripts) or untrusted remote MCP endpoints cannot be gated by server identity; `resources/read` local file URIs lack dedicated path/URI rules separate from HTTP URL SSRF.
- **Proposed Independent Implementation:** Add `mcp_server_trust` config section (`allowed_servers`, binary digest pinning for stdio commands via `securefile`, URL allowlist), explicit `mcp_resource_policy` URI/path matcher in `internal/mcp/policy`, and lightweight per-session sensitive-value taint fingerprinting in `internal/mcp/chains` (storing only HMAC/SHA-256 hashes of detected sensitive tokens returned by tools/resources to detect downstream reuse without retaining plaintext secrets).
- **Dependencies:** `internal/mcp`, `internal/config`, `internal/enforce`, `internal/receipt`.
- **Required Tests:** Cross-step secret taint test (`tool A returns Canary/DLP` -> `tool B exfiltrates` even via another encoding), untrusted MCP binary digest mismatch block test, `resources/read` `~/.ssh` URI block test.
- **Acceptance Criteria:** Server identity/binary digest mismatch fails closed; cross-call tainted outputs and forbidden `resources/read` URIs block with structured findings and signed receipts.

---

## 4. Stage 7D — Agent Integration Ecosystem

### 4.1 Safe Discovery, Configuration Wrapping, Install/Uninstall, Diagnostics & Backup
- **Status:** `MISSING` (only static YAML presets `claude-code.yaml`, `cursor.yaml`, `generic-agent.yaml` exist in `configs/`)
- **Existing Watchman Implementation:** `watchman generate config --preset <name>` writes standalone `watchman.yaml`. There is **no** discovery or integration tooling for **Claude Code, Cursor, VS Code, Cline, Zed, Codex, or OpenCode** (`internal/cli/root.go` has no `integrate` / `setup` / `install` / `uninstall` / `doctor` commands).
- **Pipelock Community Capability:** `internal/discover` + CLI setup/install/contain client config wrapping, backup/rollback, redaction-safe diagnostics.
- **Missing Functionality:**
  - Read-only discovery of installed agent/IDE MCP & proxy configurations (`~/.claude.json`, `~/.claude/settings.json`, `~/.cursor/mcp.json`, VS Code `mcp.json`, Cline settings, Zed `settings.json`, `~/.codex/config.toml`, OpenCode config, etc.) without corrupting comments/JSONC/TOML or leaking existing API keys/env tokens in diagnostic output.
  - Safe MCP command/URL wrapping (wrapping MCP servers via `watchman mcp proxy -- ...` or `HTTP_PROXY`/`HTTPS_PROXY` env wiring) with **explicit operator confirmation / `--apply`**, timestamped `0600` atomic backup prior to writes, clean `uninstall`/restore, and non-destructive `diff` / `--dry-run` mode.
  - Integration health/readiness verification against controlled fixtures.
- **Security Implications:** Without safe tooling, operators manually edit IDE configs incorrectly, risk overwriting or corrupting credentials, or leave stdio/HTTP MCP servers bypassing Watchman altogether. Conversely, naïve auto-modification tools risk silent config corruption, symlink attacks on dotfiles, or credential disclosure in backups/diagnostics.
- **Proposed Independent Implementation:** Add `internal/integrate` (adapter registry for Claude Code, Cursor, VS Code, Cline, Zed, Codex CLI, OpenCode) + `watchman integrate {scan,plan,apply,restore,status}` CLI commands. Enforce symlink rejection (`securefile`/`atomicfile`), backup creation (`~/.watchman/backups/<timestamp>` at `0700`/`0600`), secret masking in all terminal/JSON diagnostics, `--dry-run` default or preview requirement, and idempotent wrapping.
- **Dependencies:** `internal/cli`, `internal/cliutil`, `internal/atomicfile`, `internal/securefile`, `internal/redact`.
- **Required Tests:** Fixture tests for every target config format (JSON/JSONC/TOML), symlink target refusal, credential redaction in `scan`/`status`, round-trip `apply -> status -> restore` byte-for-byte identity checks.
- **Acceptance Criteria:** Verified cleanly against controlled fixture files for each environment; never overwrites without explicit apply + restorable backup, never prints secrets. *(Live host desktop app execution will be reported distinctly from fixture verification unless tested on a live app.)*

---

## 5. Stage 7E — Host-Level Containment

### 5.1 Linux Landlock, Seccomp, User Namespaces, Network Namespaces & nftables
- **Status:** `MISSING` (currently only Sysfs/Procfs capability probing in [supervisor_linux.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/process/supervisor_linux.go))
- **Existing Watchman Implementation:** `internal/process` runs `Setpgid`, `PR_SET_PDEATHSIG=SIGTERM`, and `prlimit64` (`RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, optional `RLIMIT_AS`), and reports `landlock_lsm`/`userns_sysctl` probes accurately in `watchman sandbox probe` while documenting that kernel containment is not yet applied.
- **Pipelock Community Capability:** `internal/sandbox` (`landlock_linux.go`, `seccomp_linux.go`, `launch_gate_linux.go`, `loopback_linux.go`, netns/nftables integration via `internal/cli/contain`).
- **Missing Functionality:**
  - **Linux Landlock (ABI v1–v5):** Applying read/write/execute path restrictions before child `exec` so processes can write only workspace/tmp and cannot read `~/.ssh`, `~/.aws`, `~/.gnupg`, or host root even via native binaries bypassing proxy env vars.
  - **Linux Seccomp-BPF:** Blocking high-risk syscalls (`ptrace`, `kexec_load`, `init_module`, raw socket / unprivileged `bpf`/`mount` in sandbox mode) when supported cleanly via Go/kernel filter installation in pre-exec or re-exec child trampoline.
  - **Unprivileged User/Network Namespaces (`CLONE_NEWUSER` / `CLONE_NEWNET` / private `/tmp`):** Isolating child network stack so agents cannot bypass Watchman's proxy via direct outbound `connect(2)` sockets, bridging loopback proxy / optional nftables egress containment cleanly where kernel permits without requiring root setuid.
- **Security Implications:** Currently on Linux (`watchman exec` / `mcp proxy`), an agent subprocess ignoring `HTTP_PROXY` can make direct TCP connections or read arbitrary host user files outside workspace.
- **Proposed Independent Implementation:** Build an explicit self-reexec child sandbox trampoline (`watchman __sandbox-init` or `internal/process` Linux trampoline) applying Landlock (`SYS_landlock_*` syscalls cleanly with ABI probing), optional seccomp-BPF filter, and optional unprivileged user/mount/network namespace setup, with strict vs. best-effort failure contracts (fail closed under `sandbox.strict: true` — zero silent degradation!).
- **Dependencies:** `internal/process`, `internal/config`, `internal/cli/runtime`, `internal/receipt`/`enforce`.
- **Required Tests:** Build/cross-compile on macOS + Linux runtime harness proving blocked escape attempts (read outside workspace fails `EACCES`, raw network blocked in netns, disallowed syscall killed/EPERM) cleanly.
- **Acceptance Criteria:** Honest `watchman sandbox probe` matches enforced mechanisms; strict mode fails closed when unsupported; Linux kernel enforcement must be runtime-tested in a real Linux kernel (Docker/Linux VM), not merely cross-compiled.

### 5.2 macOS Hardened Seatbelt Containment
- **Status:** `PARTIALLY IMPLEMENTED` (`NEEDS SECURITY REVIEW`)
- **Existing Watchman Implementation:** [supervisor_darwin.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/process/supervisor_darwin.go) wraps child commands with `/usr/bin/sandbox-exec -f watchman.sb` using `(allow default)`, denying reads to only 4 home dotdirs (`.ssh`, `.aws`, `.gnupg`, `.kube`) and restricting writes to `workspace` and `sandboxTmp`.
- **Pipelock Community Capability:** Hardened macOS Seatbelt profile restricting network egress (loopback proxy only / denying direct remote sockets), denying broader credential stores (`~/.config`, `~/.netrc`, `~/.git-credentials`, browser/keychain/cloud creds, `$WATCHMAN_HOME`), and limiting IPC/process escape paths.
- **Missing Functionality / Security Review Gap:** Because `(allow default)` permits all reads except 4 directories AND permits arbitrary direct TCP/UDP egress, a macOS sandboxed agent subprocess can still exfiltrate source code or `~/.netrc`/`~/.npmrc`/`~/.watchman` keys directly over the network, bypassing Watchman HTTP/MCP proxies!
- **Proposed Independent Implementation:** Add configurable hardened Seatbelt network + sensitive-read isolation in `internal/process/supervisor_darwin.go` (optionally `(deny network-outbound)` except Watchman proxy localhost socket, expanded sensitive credential read-deny list including `$WATCHMAN_HOME`, `.npmrc`, `.netrc`, `.docker`, `.git-credentials`, `.env*`, plus strict flag controls preserving compatibility).
- **Dependencies:** `internal/process`, `internal/config`, `internal/cli/runtime`.
- **Required Tests:** Live macOS `sandbox-exec` runtime bypass tests verifying direct outbound TCP fails while Watchman proxy loopback remains reachable and denied credential files return `EPERM`.
- **Acceptance Criteria:** Verified directly on macOS host that network egress outside pinned proxy loopback and credential file reads fail cleanly under hardened sandbox mode.

---

## 6. Stage 7F — Workspace Integrity Monitoring

### 6.1 Runtime File Integrity Baselines, Change Monitoring & Git Protection (`FileSentry`)
- **Status:** `MISSING` (config struct `config.FileSentry` defined in [schema.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/config/schema.go#L604) with zero runtime code)
- **Existing Watchman Implementation:** Offline `watchman scan` ([filescan.go](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/filescan/filescan.go)) and `watchman skill-scan --baseline` ([skillscan](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/internal/skillscan)).
- **Pipelock Community Capability:** `internal/filesentry`, `internal/gitprotect`, `internal/projectscan`, `internal/sentry`.
- **Missing Functionality:**
  - Runtime workspace integrity monitor covering `file_sentry.watch_paths`, `ignore_patterns`, `scan_content`, `action`, and `max_file_bytes`:
    1. Initial SHA-256 baseline capture of critical agent/workspace files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `.mcp.json`, `watchman.yaml`, `.git/hooks/*`, `.git/config`, scripts).
    2. Periodic / post-tool-call / post-subprocess diffing (and bounded watcher) detecting unexpected modifications, new executable/script creations, hidden Unicode/injection in changed files, or symlinks pointing outside workspace.
    3. Allowlisted path patterns + operator baseline update CLI (`watchman integrity {init,check,watch,approve}`).
    4. Direct wiring into `enforce.Engine` (triggering containment/block + signed `flightrecorder` receipts + `telemetry` metrics/events on tampering).
- **Security Implications:** A compromised MCP tool or prompt-injected coding agent can persistently backdoor `.git/hooks/pre-commit`, `.cursorrules`, `CLAUDE.md`, or `.mcp.json` during an otherwise benign session, compromising every future run without runtime integrity detection.
- **Proposed Independent Implementation:** Create `internal/filesentry` (bounded directory walk using `securefile`/`lstat` non-following checks, ignore matching, content scan integration with `filescan`/`scanner`, allowlisted path diffs, git hook/config tamper rules), connect cleanly to `config.FileSentry`, `mcp.Inspector` / `process.RunManaged` post-step checks + background runtime ticker, `enforce.Engine`, `receipt`, and `telemetry`.
- **Dependencies:** `internal/config`, `internal/filescan`, `internal/scanner`, `internal/securefile`, `internal/atomicfile`, `internal/enforce`, `internal/receipt`, `internal/telemetry`.
- **Required Tests:** Symlink escape refusal inside watched workspace, FIFO/oversized file bounds, `.git/hooks/post-checkout` tamper detection, allowlisted change suppression, CPU/file-count ceiling enforcement, signed receipt + flightrecorder emission tests.
- **Acceptance Criteria:** Unauthorized changes to watched critical workspace/git files produce structured findings, enforcement verdict, telemetry counter, and signed receipt without unbounded recursion or high CPU idle cost.

---

## 7. Stage 7G — Evidence & Verification Ecosystem

### 7.1 Audit Packets, Standalone / Cross-Language Verifier, Coverage & External Anchoring
- **Status:** `PARTIALLY IMPLEMENTED` (strong local + remote receipt/chain verification exists; external verification ecosystem tooling missing)
- **Existing Watchman Implementation:**
  - `internal/receipt`, `internal/flightrecorder`, `internal/evidence` (`VerifyPath`, `VerifyBytes`, `Export`, `VerifyRemote`, `Compare`), `internal/evidence/remote` (SSRF-safe sink delivery, durable queue, SigV4), `internal/evidence/sink`, and `watchman evidence {record,verify,inspect,export,status,sinks,delivery-status,verify-remote}`.
- **Pipelock Community Capability:** Standalone `pipelock-verifier` + `wasm` verifier, portable forensic `auditpacket` archives + coverage scorecards, `internal/anchor` (local signed anchor + Sigstore Rekor transparency log anchoring), cross-language parity test vectors.
- **Missing Functionality:**
  1. **Self-contained forensic audit packet export/verify (`auditpacket`):** Bundling config policy hash, trusted public keys, manifest, segments, checkpoints, remote comparison proof, and verification summary into a reproducible verifiable bundle/directory/tar archive with integrity manifest.
  2. **Standalone decoupled verifier binary & WASM verifier target:** Extract pure offline verification CLI/library target (`cmd/watchman-verifier` and/or `js/wasm` verification entrypoint) cleanly testable independent of Watchman proxy runtime dependencies.
  3. **Cross-language verification compatibility spec & golden test vectors:** Machine-readable canonical test corpus + JSON Schemas (`schemas/`) verifying external Python/Node/Go scripts reproduce identical `receipt_hash`, `entry_hash`, and Ed25519 signature verification results.
  4. **Transparency anchoring & coverage attestation (`internal/anchor`):** Signed local anchor commitments (`watchman evidence anchor`) and opt-in external transparency log anchoring (e.g., Rekor-compatible API via Watchman's SSRF-safe dialer/TLS verifier) proving a chain head existed prior to time `T` even if the local host is later compromised.
- **Security Implications:** Without external timestamped hash anchoring or portable verifier bundles, off-host detection relies solely on the remote evidence sink being configured and trusted, and third-party auditors must install the full Watchman binary.
- **Proposed Independent Implementation:** Extend `internal/evidence` with `packet.go` (portable audit packet pack/verify) + `coverage.go` (coverage summary across configured boundaries), create `internal/anchor` (local anchor commitments + opt-in HTTP transparency log client built strictly over Watchman's SSRF-pinned TLS HTTP client), add `cmd/watchman-verifier` / `js/wasm` verifier wrapper, and publish golden vector fixtures in `testdata/` + `docs/` JSON schemas.
- **Dependencies:** `internal/receipt`, `internal/evidence`, `internal/flightrecorder`, `internal/proxy` (`SafeDialContext`), `internal/signing`, `internal/cli/evidence`.
- **Required Tests:** Tampered audit-packet refusal, golden vector parity tests (including standalone shell/Python independent Ed25519 verification script in test!), `js/wasm` compile/verify test, SSRF/redirect refusal on external anchor URLs, negative test proving remote ack != immutable retention.
- **Acceptance Criteria:** External script/verifier independently validates Watchman receipts and audit packets offline using published vectors/schemas; transparency anchoring never falsifies immutability guarantees.

---

## 8. Stage 7H — Operator Experience

### 8.1 Unified Reports (`SARIF` / Security Report), Expanded `explain`, Unified `doctor`, & Grafana/Alerting Assets
- **Status:** `PARTIALLY IMPLEMENTED`
- **Existing Watchman Implementation:**
  - `internal/cli/diag/check.go` (YAML/warnings/advisories/URL check), `health.go` (`--liveness`), `test.go`.
  - `internal/cli/explain.go` (URL, `--file`, `--text` with stage trace & remediation hints).
  - `internal/telemetry` (Prometheus `/metrics` behind bearer auth, cardinality cap 512, webhook/syslog/NDJSON exporters) + `internal/cli/telemetry/telemetry.go`.
- **Pipelock Community Capability:** `assess` (HTML/JSON security reports), `sarif`, unified `doctor`/diagnostics, `explain` for responses/MCP/receipts/events, Prometheus alert rules + Grafana dashboard JSON.
- **Missing Functionality:**
  1. **Unified integration & host readiness diagnostics (`watchman doctor`):** Single command consolidating config posture warnings, key permissions, sandbox capabilities, agent integration state, evidence health, remote sink reachability/queue health, and strict security gaps.
  2. **Expanded `watchman explain`:** Explaining MCP tool call payloads (`--mcp`), HTTP/model response bodies (`--response`), or recorded evidence receipt/flight-recorder entries (`--receipt`, `--seq`) with stage-by-stage rule provenance.
  3. **Structured Security Reports & SARIF output:** Adding `--format sarif` / `watchman report` generating redaction-safe agent activity summaries, risk summaries, and CI-friendly SARIF findings from `scan`, `skill-scan`, and `evidence`.
  4. **Operator Monitoring Assets:** Pre-built Prometheus alerting rules + Grafana JSON dashboard under `deploy/observability/` visualizing only Watchman's bounded `telemetry` metrics (without high-cardinality or secret-bearing labels).
- **Security Implications:** Poor operator diagnostics lead to disabling security checks (`enforce: false`, permissive mode) instead of tuning specific suppressions/allowlists. Any dashboard/report endpoint/file must remain strictly read-only and redacted (`no raw URL queries/credentials/secrets/tool args`).
- **Proposed Independent Implementation:** Extend `internal/cli/explain.go`, add `internal/cli/diag/doctor.go`, add `internal/report` (redacted JSON/Markdown/SARIF reports for scan/skill-scan/evidence), and add `deploy/observability/grafana-dashboard.json` + `prometheus-alerts.yaml` matching `internal/telemetry/metrics.go` exact metric names.
- **Dependencies:** `internal/cli`, `internal/cli/diag`, `internal/evidence`, `internal/telemetry`, `internal/scanner`, `internal/filescan`, `internal/skillscan`.
- **Required Tests:** Redaction checks verifying zero raw secrets/bearer tokens/userinfo enter SARIF/JSON/HTML/Markdown reports; `doctor` exit codes and metric-name consistency test against `internal/telemetry` Prometheus names.
- **Acceptance Criteria:** `watchman doctor`, extended `explain`, SARIF/security reports, and Grafana dashboard align cleanly with implemented Watchman metrics and strict redaction guarantees.

---

## 9. Stage 7I — Adversarial Security Gauntlet

### 9.1 End-to-End Reproducible Security Gauntlet
- **Status:** `PARTIALLY IMPLEMENTED`
- **Existing Watchman Implementation:** `watchman test` runs offline static scanner vectors across 7 categories; 14 fuzz targets exist in Go tests + CI workflows.
- **Pipelock Community Capability:** Dedicated reproducible multi-category adversarial gauntlet harness (`attacks-blocked`, baseline/acceptance scorecards, `continuous-gauntlet.yaml` workflow, HTTP/MCP/WebSocket/FS/Evidence bypass regression scenarios).
- **Missing Functionality:** Unified end-to-end live-runtime gauntlet exercising:
  - Prompt injection (raw + encoded + HTML hidden traps + SSE split across events)
  - Secret exfiltration (env, cloud, BIP-39, split JSON/chunks, crypto address)
  - SSRF (cloud metadata, decimal/hex/NAT64 IP encodings), live DNS rebinding, redirect bypass (cross-origin/metadata redirect)
  - WebSocket abuse (fragmented payload DLP, binary frame block, compression stripping)
  - MCP tool poisoning (hidden tags, Unicode Tags, shadowing, `readOnlyHint` lie, mid-session rug-pull drift, tool chains, A2A Agent Card drift)
  - Evidence tampering & remote queue exhaustion (receipt bit flip, segment gap/truncation, forged manifest, queue saturation fail-closed/best-effort)
  - Configuration attacks (unknown keys, YAML multi-doc, duplicate JSON keys, immutable floor override attempt)
  - Filesystem & resource exhaustion (symlink/FIFO traps, body size/depth/CPU caps)
  - Machine-readable JSON scorecard output (`expected` vs `actual`, control verified, synthetic non-live credentials only).
- **Security Implications:** Unit tests validate individual components, whereas cross-layer bypasses (e.g., DNS rebind after redirect, SSE split across proxy frames, MCP -> workspace tamper -> receipt chain) require a full-pipeline gauntlet run cleanly in CI and locally.
- **Proposed Independent Implementation:** Create `internal/gauntlet` (self-contained in-process test harness spinning ephemeral local mock upstreams, live Watchman `enforce.Engine` + `proxy.Proxy` + `mcp` + `flightrecorder` + `evidence` + synthetic DNS/redirect servers cleanly inside Go) exposed via CLI (`watchman gauntlet`) or `go test ./internal/gauntlet` + documented scenario catalog in `docs/adversarial-gauntlet.md`.
- **Dependencies:** All security boundaries (`scanner`, `proxy`, `mcp`, `enforce`, `flightrecorder`, `evidence`, `filesentry`, `process`, `config`).
- **Required Tests:** Every scenario runs cleanly with `go test -race -count=1 ./internal/gauntlet` without network access or real secrets.
- **Acceptance Criteria:** Deterministic pass across all 16 attack categories producing structured scorecard output; every newly discovered bypass during Stage 7 becomes a permanent regression scenario.

---

## 10. Capabilities Explicitly Classified NOT APPLICABLE (Excluded ELv2)

Consistent with Watchman's Apache-2.0 charter (`docs/architecture.md`, `NOTICE`):
- Conductor multi-tenant SaaS fleet control plane (`enterprise/`)
- Multi-agent central registry dashboard / OIDC web portal / Fleet sinks
- Commercial license key service (`cmd/license-service/`) and `//go:build enterprise` feature gates

---

## 11. Summary Matrix

| Stage | Capability Area | Classification | Priority |
|---|---|---|---|
| **7A** | Core DLP patterns, BIP-39 seed phrases, multi-layer decoding, URL/DNS SSRF | **IMPLEMENTED** (expand DSL/provider patterns) | Medium |
| **7A** | Cryptocurrency public addresses (`addressprotect`) | **MISSING** | High |
| **7A** | Structured JSON/MCP content high-entropy + split-string detection | **PARTIALLY IMPLEMENTED / NEEDS SECURITY REVIEW** | High |
| **7B** | Buffered response scanning, HTML Shield, compression limits | **IMPLEMENTED** | Done |
| **7B** | HTTP SSE streaming + rolling cross-event windows + streaming redaction + large JSON stream scan | **MISSING / NEEDS SECURITY REVIEW** | **Critical Priority** |
| **7C** | MCP tool poisoning, arg policy, chains, session binding | **IMPLEMENTED** (policy/chain refinement) | Medium |
| **7C** | MCP schema manipulation, persistent baselines/review, resource URI policy, server trust/identity | **PARTIALLY IMPLEMENTED / MISSING** | High |
| **7D** | Agent environment discovery, safe wrapping, backup/restore (`Claude Code`, `Cursor`, `VS Code`, `Cline`, `Zed`, `Codex`, `OpenCode`) | **MISSING** | High |
| **7E** | Host-level containment: Linux Landlock / Seccomp / NetNS / UserNS + hardened macOS Seatbelt network/read lock | **MISSING / PARTIALLY IMPLEMENTED** | High |
| **7F** | Runtime workspace integrity monitoring (`FileSentry`, `.git/hooks`, config baseline/events) | **MISSING** | High |
| **7G** | Receipts, flight recorder, offline + remote compare | **IMPLEMENTED** | Done |
| **7G** | Audit packets, standalone/WASM verifier, cross-language vectors, transparency anchoring (`anchor`) | **MISSING** | Medium |
| **7H** | Unified `doctor`, extended `explain`, SARIF/security reports, Grafana/alerting assets | **PARTIALLY IMPLEMENTED / MISSING** | Medium |
| **7I** | End-to-end adversarial security gauntlet | **PARTIALLY IMPLEMENTED / MISSING** | High (Capstone) |
