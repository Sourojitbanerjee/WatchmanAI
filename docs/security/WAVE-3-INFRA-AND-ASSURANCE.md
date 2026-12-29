# WatchmanAI — Wave 3 Infrastructure & External Assurance Tracker

**Date:** 2026-12-29  
**Baseline:** `HEAD` `a0c79e7` (`main`).  
**Honesty note:** No external cloud infrastructure, GitHub repository setting, native Windows/Linux privileged host, or third-party penetration test can be executed from this local macOS workstation. Every item below distinguishes **empirically verified locally**, **configured in workflows (awaiting GitHub run)**, **missing local tooling / daemon**, and **requires external owner/infra/vendor action**.

---

## 1. Status Matrix — CI Gates, Tooling & Supply Chain

| Gate | Local Status | GitHub Actions Status | Exact Action / Limitation |
|---|---|---|---|
| `gosec` (`v2.22.11`) | **PASS** (`-severity=high -confidence=high`: **0** issues; full JSON: 40 total, 0 High/High, 2 `G304` CA reads now hardened via `securefile.Read`) | **Configured** in `ci.yml` (`security`) & `security-continuous.yml` (with full JSON artifact upload) | Confirm run on GitHub after push. |
| `staticcheck@v0.8.2` | **PASS** (`0` findings) | Configured in `ci.yml` (`Validate`) & `release.yml` | Confirm run after push. |
| `govulncheck@v1.9.0` | **PASS** (`No vulnerabilities found.`) | Configured in `ci.yml` (`security`), `security-continuous.yml`, `release.yml` | Confirm run after push. |
| `go test -race -count=1 ./...` | **PASS** (65/66 in full run + `internal/session` `-race -count=10` after `reaper_test.go` unwind fix) | Configured in `ci.yml` (`Test`) & `release.yml` | Confirm run after push. |
| `fuzz-smoke` (32 targets × 10s) | **PASS** post-Wave-1/2/3 (EXIT 0, 7m28s combined run) | Configured in `ci.yml` (`Fuzz smoke`) & `fuzz-scheduled.yml` | Confirm run after push. |
| `website` (`pnpm audit --audit-level=high`, `typecheck`, `lint`, `build`) | **PASS** (`No known vulnerabilities found`, 0 warnings/0 errors, build 422ms) | **Configured** in `ci.yml` (`Website`, now includes `pnpm audit --audit-level=high`) | Confirm run after push & live Vercel headers. |
| `gitleaks` | **TOOL MISSING** (`gitleaks` not installed locally) | Configured in `ci.yml` (`Dependency and secret scan`, `gitleaks-action@v2.3.9`) | Confirm GitHub CI run passes on `a0c79e7`; optionally `brew install gitleaks` locally. |
| `semgrep` | **TOOL MISSING** locally | Not configured | Add pinned Semgrep workflow or Semgrep Cloud integration with owner token. |
| `trivy` | **TOOL MISSING** locally; Docker daemon **DOWN** | Not configured | Add pinned Trivy container/filesystem scan in `ci.yml` (`container` job) or `security-continuous.yml`. |
| `hadolint` | **TOOL MISSING** locally | Not configured | Add Dockerfile linting step (`hadolint`) in `ci.yml` (`deployment` or `container` job). |
| Container build & smoke | Docker binary present, **daemon DOWN** | Configured in `ci.yml` (`Container build and smoke`) | Confirm run on `a0c79e7`. |
| Signed releases & provenance | Negative tests pass (`test-verify-release`) | Configured in `release.yml` (Cosign + `actions/attest-build-provenance@v4.2.2`) | **No tagged release executed yet.** Push a signed `v0.1.0` tag when ready to validate end-to-end. |
| GitHub branch protection | Cannot inspect (`gh` CLI missing) | External repo setting | Enable on `main`: require PR review, forbid force-push/deletion, require status checks (`Validate`, `Test`, `Fuzz smoke`, `Deployment configuration`, `Dependency and secret scan`, `Container build and smoke`, `Website`). |

---

## 2. Untruncated `gosec@v2.22.11` Triage (40 Findings)

**Command run:**
```bash
GOTOOLCHAIN=go1.26.12 go run github.com/securego/gosec/v2/cmd/gosec@v2.22.11 \
  -fmt=json -out=<scratch>/gosec.json -quiet ./...
```

**Stats:** `files: 187`, `lines: 56100`, `nosec: 0`, `found: 40` (**0 High/High**).

| Rule | Sev / Conf | Count | Disposition & Verified Notes |
|---|---|---|---|
| `G101` | HIGH / LOW | 3 | **False positive:** `internal/mcp/proxy_http.go:41` (`headerWatchmanToken = "X-Watchman-Session-Token"` header name constant) and `internal/config/dlp_patterns.go:24,27` (DLP detection regexes, already annotated `//nolint:gosec`). |
| `G115` | HIGH / MEDIUM | 13 | **Reviewed — bounded/intentional:** `approval.go:168,171` (field length `uint32`), `flightrecorder/recorder.go:624,652` & `evidence/remote/forwarder.go:218` (`uint64(CheckpointInterval)` validated positive), `scanner/validators.go:363` (low-32-bit bignum limb truncation paired with `x >> 32`), `scanner/address_validators.go:155,164,177` (small constants `0..4`, `5`/`8`), `wsutil/wsutil.go:72` (`byte` shift, max `65535`), `telemetry/runner.go:185` (`attempt < maxRetries`, max `10`), `destination/ip.go:103` (`bits < 64`). |
| `G204` | MEDIUM / HIGH | 1 | **Intentional:** `internal/process/supervisor.go:144` (`exec.Command(resolvedCmd, spec.Args...)` is Watchman's supervised child runner). |
| `G304` | MEDIUM / HIGH | 5 | **Reviewed & hardened:** `queue.go:567` (`secperm.TooPermissive`), `health.go:192` (non-symlink `0700` dir + `O_CREATE|O_EXCL`), `audit.go:302` (`IsRegular()`). `telemetry.go:166` and `cli/runtime/run.go:381` (`tls_client_ca_file`) **upgraded to `securefile.Read` (symlink-reject + 1 MiB cap)**. |
| `G306` | MEDIUM / HIGH | 1 | **False positive (public cert):** `internal/certgen/certgen.go:162` writes the **public** CA certificate as `0644`; private key on line `165` uses `0600`. |
| `G104` | LOW / HIGH | 2 | **Best-effort audit:** `internal/enforce/engine.go:342,357` ignore return error of `recordPolicyConfigAudit(...)`. |
| `G602` | LOW / HIGH | 15 | **Needs per-line bounds check confirmation:** slice/array indexing warnings in `internal/scanner/` (`validators.go`, `keccak.go`, `entropy.go`, `address_validators.go`). |

---

## 3. OS & Infrastructure Isolation Checklist (External / Deployment)

1. **Separate OS UIDs / least privilege:**
   - Run the Watchman runtime under a dedicated unprivileged UID (`65532` in container defaults).
   - Keep `approvals.state_hmac_key_file`, Ed25519 signing keys, and admin/principal token files owned by a secret-delivery/init boundary with mode `0600` (separate from the agent process UID so Wave 1 HMAC closes cross-UID tampering as well as accidental corruption).
   - Run untrusted AI agent processes under a distinct UID with no read/write access to Watchman's config, state, evidence, or key directories.
2. **KMS / HSM-backed keys:**
   - Replace file-backed Ed25519 receipt signing keys and approval HMAC keys with KMS/HSM envelope signing (AWS KMS, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault Transit, or PKCS#11) so compromised host RAM/disk cannot exfiltrate raw signing keys.
   - Automate key rotation and publish retired public keys in `evidence.trusted_public_keys` for historical receipt verification.
3. **WORM / Object Lock remote evidence sink:**
   - Ship receipts continuously via `evidence.remote` to an immutable destination (e.g., S3 Object Lock in Compliance mode, GCS Bucket Lock, or Azure Immutable Blob Storage) with separate AWS/cloud account write-only IAM credentials (no delete/overwrite).
   - Alert on delivery failures, queue saturation, and sequence-number/checkpoint gaps.
4. **Linux network & syscall isolation:**
   - On a native Linux host/runner, execute end-to-end tests verifying `sandbox.network_mode: deny` (`CLONE_NEWNET` with `CAP_SYS_ADMIN` / user namespaces where permitted) blocks raw TCP, UDP, Unix, and DNS sockets from child processes.
   - Pair container/Kubernetes deployments with default-deny egress `NetworkPolicy`, seccomp profiles, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and dropped capabilities (or eBPF/Cilium L4/L7 egress enforcement for transparent non-proxyable workloads).
5. **Native Windows `T-14` verification:**
   - Execute full Windows test suite on a native `windows-latest` runner covering Job Object `CREATE_SUSPENDED` assignment, `CTRL_BREAK_EVENT` graceful stop, NTFS ACL permission checks, symlink/reparse-point rejection, and `LockFileEx` locking.

---

## 4. Private Vulnerability Disclosure Program & Third-Party Pentest Brief

### 4.1 Private Vulnerability Disclosure (`SECURITY.md`)
- [SECURITY.md](file:///Users/sourojitbanerjee/Desktop/WatchmanAI/SECURITY.md) is already authored and complete (safe reporting, triage flow, severity rubric, 90-day coordinated disclosure guideline, no-retaliation policy, pre-release scope).
- **Owner action required on GitHub:** Enable **Settings → Code security and analysis → Private vulnerability reporting** so <https://github.com/Sourojitbanerjee/WatchmanAI/security/advisories/new> renders a working **Report a vulnerability** button (and add a verified security email or PGP key only once active).

### 4.2 Third-Party Penetration Test / Red-Team Scope Brief
- **Engagement type:** Grey-box application + infrastructure security assessment (separate from automated CI/fuzzing).
- **In-scope assets:**
  - Watchman Go binary (`cmd/watchman`, Fetch proxy, Forward HTTP/CONNECT + TLS MITM proxy, WebSocket proxy, MCP stdio/HTTP proxy, A2A scanning).
  - Admin API (`/api/v1/{killswitch,containment,approvals}`), RBAC (`viewer`/`operator`/`approver`/`admin`), dual-control approvals, TLS 1.3/mTLS, rate limiter, `/metrics`.
  - Receipt signing, flight recorder, remote evidence forwarding, approval HMAC state, persistent tool baseline, rule bundle verification.
  - Docker/Kubernetes reference manifests + deployed `website/` (Vercel CSP/header verification, DOM/XSS/clickjacking/supply-chain checks).
- **Priority threat scenarios:** Cross-role RBAC bypass, dual-control self-approval/race bypass, SSRF/DNS-rebinding/IPv6-mapping bypass, HTTP smuggling / framing differentials, WebSocket/SSE boundary smuggling, MCP tool poisoning/rug-pull evasion, Unicode/multi-encoding DLP evasion, approval/state tampering, release-verification bypass.
- **Out-of-scope:** Third-party LLM/MCP SaaS infrastructure, DDoS against live hosting, social engineering, physical attacks.
- **Deliverables:** Reproducible PoCs, CVSS + Watchman boundary severity ratings, remediation verification re-test, and redacted executive summary for public/enterprise customers.
