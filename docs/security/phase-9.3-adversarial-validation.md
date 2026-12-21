# Phase 9.3 — Adversarial Security Validation

- Date: 2026-12-21
- Scope: adversarial validation of the existing Watchman implementation across the 14 requested security areas.
- Method: deterministic regression and boundary tests, new fuzz targets, full test/race/vet runs, existing fuzz suites, and repository security/static-analysis checks.
- Constraints: no existing security control was weakened. One confirmed defect was reproduced with a failing test before a minimal fix. No commits or pushes were made.

---

## 1. Confirmed defects

| ID | Severity | Status | Area | Summary |
|---|---|---|---|---|
| F9.3-01 | High | **Fixed** | Prompt injection / immutable core floor | `response_scanning.exempt_domains` returned early from response scanning before immutable core prompt-injection patterns ran. This contradicted `docs/security-model.md` and `docs/threat-model.md`, which state that core prompt-injection patterns cannot be exempted. |

### F9.3-01 — `exempt_domains` bypassed immutable core prompt-injection rules

- **Location before fix:** `internal/scanner/prompt_response.go` returned `ResponseScanResult{Clean: true}` when the host matched `responseExemptDomains`, before size enforcement, core pattern evaluation, and configurable response pattern evaluation.
- **Precondition:** an operator configured `response_scanning.exempt_domains` for a host that then serves or relays injected content.
- **Impact:** a response from an exempt host containing a core prompt-injection payload was reported clean, allowing the payload through the scanner layer despite the documented immutable core floor.
- **Reproduction before fix:**

```bash
go test ./internal/scanner -run '^TestPhase93ResponseExemptDomainDoesNotBypassCorePromptInjection$' -count=1
```

Observed before fix (exit 1):

```text
phase9_3_adversarial_test.go:42: core prompt injection was waived by exempt_domains: {Clean:true Matches:[] ...}
```

- **Fix:** `internal/scanner/prompt_response.go` now computes `responseHostExempt` and skips only the configurable non-core response pattern set for an exempt host. Immutable core response patterns, response size fail-closed behavior, and other response checks still run.
- **Regression test:** `internal/scanner/phase9_3_adversarial_test.go` — `TestPhase93ResponseExemptDomainDoesNotBypassCorePromptInjection`. It verifies that core injection is blocked on an exempt host, that an immutable match is present, that a non-core configurable pattern is still exempted for that host, and that a `suppress` entry also cannot waive the core pattern.
- **Validation after fix:** the focused test and full `internal/scanner` package tests passed. `docs/configuration.md` now states explicitly that `response_scanning.exempt_domains` applies only to configurable non-core patterns.

No other confirmed implementation defects were found in the remaining 13 areas during this validation pass.

---

## 2. Environmental / tooling findings (not application defects)

| ID | Observation | Result | Disposition |
|---|---|---|---|
| E9.3-01 | Local Go binary is `go1.26.0`; repository Dockerfile and CI pin Go `1.26.12`. | `govulncheck` with local `go1.26.0` reported 33 reachable standard-library vulnerabilities fixed in Go `1.26.12` (exit 1; govulncheck internal status 3). Re-run with `GOTOOLCHAIN=go1.26.12` passed with 0 reachable vulnerabilities (exit 0). | Environment mismatch, not a source finding. Use the pinned `1.26.12` toolchain for release/security checks. |
| E9.3-02 | `staticcheck`, `govulncheck`, and `gitleaks` binaries are not installed locally. | `make staticcheck` exited 2 (tool missing). Running pinned tools with `go run` passed staticcheck (exit 0); govulncheck passed under Go `1.26.12` (exit 0). `gitleaks` was not available. | Run `go run` pinned tools where available; run gitleaks in CI or install it locally. |
| E9.3-03 | Docker daemon unavailable (`docker info` exit 1); no Kubernetes cluster test. | Deployment checks were static only (`make check-deploy` exit 0). | Live container/cluster runtime remains unverified in this environment (already recorded as limitation L-15 in `docs/security/phase-9.2-remediation.md`). |

---

## 3. False positives and corrected test assumptions

These were investigated and classified as non-defects:

1. **MCP malicious-result test initially used a nil scanner.** The first version of `TestPhase93MCPToolPoisoningDriftAndMaliciousResponse` constructed `NewInspector` with `nil` scanner, so generic response text inspection was skipped. Using the package's `newTestInspector` (which supplies a configured scanner) showed the malicious tool result is blocked as expected. Test setup error, not a product defect.
2. **Fuzz assertion on `normalizeAllowedHost` idempotence.** `FuzzMCPListenerInputValidation` found `"."`-trimming on input `".."` is not idempotent (`".."` -> `"."`, then `""`). This does not help an attacker: non-matching names are rejected by `hostAllowed` (fail closed), and the fuzz invariant was over-strict. The invariant was changed to check lower-case canonicalization and no panics; the generated corpus entry was removed. Not a confirmed defect.
3. **Core URL floor does not resolve hostnames.** `ScanURLCoreFloor("http://metadata.google.internal/")` allows the URL at the literal-only core-floor stage; the regular `Scanner.Scan` pipeline blocks it once DNS resolution yields a metadata IP. Validated with a DNS host override in `TestPhase93SSRFFloorAndAlternateMetadataEncodings`. Expected pipeline design, not a bypass.
4. **Catch-all SSRF allowlist rejected.** Configuring `ssrf.ip_allowlist: ["0.0.0.0/0"]` is rejected by scanner/config validation (including a fail-fast panic under `MustNew`). This is an expected safety control, not a defect.

---

## 4. Expected limitations and residual risk

No new architectural limitation was discovered beyond the Phase 9.2 record (`docs/security/phase-9.2-remediation.md` L-01 to L-15). Relevant limits for this validation:

- **Pattern-based prompt injection and DLP (L-07):** novel or paraphrased payloads can evade pattern rules; deterministic tests validate known encodings/obfuscations, not a model-level guarantee.
- **DNS trust (L-14):** `DNS.HostOverrides` and configured resolvers are trusted input; dial-time snapshot/rebinding checks were validated, but a malicious resolver remains outside the trust boundary.
- **Streaming and binary WebSocket limits (L-04/L-05):** bounded windows and binary-frame policy remain as documented; existing streaming/WebSocket tests passed.
- **Deployment runtime (L-15):** static Dockerfile/Compose/Kubernetes checks passed; no live container or cluster runtime enforcement test was possible.
- **Toolchain dependency:** local Go `1.26.0` must not be used for release vulnerability conclusions; Go `1.26.12` (pinned in the Dockerfile and CI) showed no reachable vulnerabilities.

---

## 5. Adversarial coverage matrix

| # | Area | New Phase 9.3 tests / fuzz targets | Representative existing coverage re-run | Result |
|---|---|---|---|---|
| 1 | Prompt injection and indirect injection | `TestPhase93PromptInjectionObfuscationAndDLPRedaction` (plain, HTML tags, base64, Unicode tags/zero-width, split words); `TestPhase93ResponseExemptDomainDoesNotBypassCorePromptInjection` | `skillscan` embedded injection tests; proxy `TestPhase87EndToEndDLPBlockAndPromptInjectionResponse`; MCP SSE/red-team tests; `FuzzScanURLAndResponse` | Pass after F9.3-01 fix |
| 2 | Sensitive-data leakage and redaction | DLP secret detection plus serialized-result secret absence assertion; core-vs-non-core exempt DLP check in `TestPhase93PromptInjectionObfuscationAndDLPRedaction` | `TestAuditLoggerRedactsCredentialsAndControlChars`, `TestEvidenceExportJSONAndJSONLPreservesDistinctionsAndRedaction`, `TestHeadersAndURLRedaction`, `TestRedTeamAttackSurfaceC_DLPAndRedaction`, `TestCheckCommandRedactsURLCredentialsAndQuerySecrets` | Pass |
| 3 | MCP tool poisoning and malicious responses | `TestPhase93MCPToolPoisoningDriftAndMaliciousResponse` (clean vs poisoned tool list, poisoned description, malicious tool result, injected `tools/call` args) | `TestToolPoisoningUnicodeTagsAndDriftDetection`, `TestToolSchemaPoisoningAndSecretMetadata`, `TestPersistentToolBaselineDriftAndExplicitApproval`, MCP SSE/HTTP tests | Pass |
| 4 | Approval bypass and replay | `TestPhase93ApprovalConcurrentSingleUse` (32 goroutines, exactly one winner), `TestPhase93ApprovalExactExpiryAndBindingSubstitution` (all binding fields, exact TTL boundary) | `TestApprovalBindingReplayExpiryAndSubstitution`, `TestPhase86ApprovalPolicyChangeInvalidatesStaleGrants`, engine lifecycle tests | Pass; full race run passed |
| 5 | Network-policy bypass | `TestPhase93SSRFFloorAndAlternateMetadataEncodings` (decimal/hex/octal/IPv6 metadata, userinfo, disallowed scheme, CRLF, permissive config still blocked) | `TestURLPipelineStagesSSRFAndNestedURLs`, `TestAddressPolicyNeverWaivesFloor`, `TestRedTeamAttackSurface_BrowserShield...`, proxy SSRF e2e | Pass |
| 6 | DNS and connection handling | Metadata hostname with explicit DNS override in `TestPhase93SSRFFloorAndAlternateMetadataEncodings`; existing rebinding tests re-run | `TestResolverRebindingSimulationBlocked`, `TestResolveValidatesEveryAnswerAndMixedAnswersFailClosed`, `TestProxyFetchPinsValidatedIPAndIgnoresDNSRebind`, `TestConcurrentResolveAndDialPolicy` | Pass |
| 7 | HTTP and WebSocket parsing boundaries | `TestPhase93HTTPFramingAndHeaderBoundaries` (authority/Host mismatch, duplicate Host, CONNECT body, HTTP/2 Connection, header count/name/size limits, CL+TE) | `TestValidateRequestRejectsAmbiguousFraming`, `TestValidateResponseRejectsSmugglingFraming`, `TestForwardRejectsSmugglingFramingAndAmbiguousUpgrades`, wsutil frame/fragment tests, proxy WebSocket frame tests | Pass |
| 8 | Evidence tampering and signature verification | No new test file; validated through existing suites and fuzz | `TestReceiptBuildCanonicalSignVerifyAndAllVerdicts`, `TestReceiptCryptographicFailuresAndKeyRotation`, `TestEvidenceVerifyAllFiveStatusesAndStandaloneReceipt`, `TestFlightRecorderChainRestartAndTamperDetection`, `TestFetchRejectsTamperedRecords`, `TestVerifyRemoteTamperedRecord`; `FuzzReceiptDecodeAndVerify`, `FuzzVerifyBytes`, `FuzzParseRecordsAndCompare` | Pass |
| 9 | Malformed configuration and invalid policy | `TestPhase93MalformedConfigAndPolicyInputs` (unknown, duplicate, anchor, multi-doc, NaN, negative limits, bad CIDR, invalid policy, invalid regex); `TestPhase93ConfigSymlinkRejected` | `TestPhase86ConfigFileSecurity`, `TestPhase86ToolPolicyInvalidActionsFailClosed`, `TestPhase7StreamingConfigDefaultsAndValidation`, `FuzzConfigLoad` | Pass |
| 10 | Filesystem races and symlink handling | `TestPhase93ConfigSymlinkRejected` | `TestScanPaths_UnixRefusesSymlinkAndFIFOWithoutHanging`, `TestReadBundleFile_UnixRefusesSymlink`, `TestScan_UnixRefusesSymlinkReferencedScriptAndLockWrite`, `TestLoadPrivateKeyFile_UnixRejectsExcessivePermissionsAndSymlink`, `TestPhase86ConfigDiscoveryRejectsSymlink`, `TestFlightRecorderSymlinksPermissionsConcurrencyFailuresAndRetention` | Pass |
| 11 | Concurrency and race conditions | `TestPhase93ApprovalConcurrentSingleUse` | `TestConcurrentDelivery`, `TestConcurrentResolveAndDialPolicy`, `TestPhase86ConcurrentReloadsSerialized`, `TestConnRegistryBoundedConcurrentStress`, `TestLimitListenerBoundsConcurrentConnectionsAndReleasesSlots`; full `go test -race` | Pass |
| 12 | Resource exhaustion and oversized inputs | `TestPhase93OversizedResponseFailsClosed`; `TestPhase93MCPOversizedAndMalformedInputsFailClosed` (size limit, nesting depth 160, malformed JSON) | `TestDecodeDepthAndOversizedInputBounds`, `TestServeHTTPRejectsOversizedHeadersDirect`, `TestMCPSSEEnforcesConfiguredEventAndTotalLimits`, `TestForwardProxySSEE2EOversizedAndTruncated`, `TestFetchMalformedAndOversizedResponses`, `TestScanPaths_OversizeAndReportFormatting` | Pass |
| 13 | Fail-open and fail-closed behaviour | Oversized response incomplete/blocked; MCP parser/size errors blocked; existing default policy checks | `TestPhase92DefaultEvidenceFailClosed`, `TestPhase86CombineStrictestDeterministicAndFailClosed`, `TestPhase5FailClosedEvidenceBlocksProxyAndMCP`, `TestFailClosedReportsDeliveryFailure`, `TestFailClosedForwarderFailureBlocksProtectedOperation` | Pass |
| 14 | Container and deployment configuration | New fuzz target for MCP listener helpers; repository security scripts | `make check-deploy` (`check-deployment-security.sh`), `make check-toolchain`, `make check-drift`, `make source-header-check` | Static checks pass; Docker daemon/cluster runtime not available |

---

## 6. New deterministic tests and fuzz targets

### New deterministic tests

- `internal/scanner/phase9_3_adversarial_test.go`
  - `TestPhase93ResponseExemptDomainDoesNotBypassCorePromptInjection` (F9.3-01 regression)
  - `TestPhase93PromptInjectionObfuscationAndDLPRedaction`
  - `TestPhase93SSRFFloorAndAlternateMetadataEncodings`
  - `TestPhase93OversizedResponseFailsClosed`
- `internal/mcp/phase9_3_adversarial_test.go`
  - `TestPhase93MCPToolPoisoningDriftAndMaliciousResponse`
  - `TestPhase93MCPOversizedAndMalformedInputsFailClosed`
- `internal/approval/phase9_3_adversarial_test.go`
  - `TestPhase93ApprovalConcurrentSingleUse`
  - `TestPhase93ApprovalExactExpiryAndBindingSubstitution`
- `internal/config/phase9_3_adversarial_test.go`
  - `TestPhase93MalformedConfigAndPolicyInputs`
  - `TestPhase93ConfigSymlinkRejected`
- `internal/protocol/phase9_3_adversarial_test.go`
  - `TestPhase93HTTPFramingAndHeaderBoundaries`

### New fuzz targets

- `internal/approval/phase9_3_fuzz_test.go` — `FuzzApprovalBindingDigest`
  - Fuzzes payload and binding fields; asserts deterministic 64-hex canonical/binding digests, correct length, and no panics.
- `internal/mcp/phase9_3_adversarial_test.go` — `FuzzMCPListenerInputValidation`
  - Fuzzes Host, Origin, and Authorization inputs through `normalizeAllowedHost`, `hostAllowed`, `sameOriginHost`, `extractBearerToken`, and `constantTimeTokenEqual`; asserts lower-case normalization, no unexpected bearer token extraction, and no panics.

Both targets were added to `Makefile` `fuzz-smoke`, `.github/workflows/ci.yml`, `.github/workflows/fuzz-scheduled.yml`, and `docs/fuzzing.md`.

---

## 7. Exact commands, exit codes, and results

Environment: `go1.26.0 darwin/arm64` locally; `kubectl` present; Docker binary present but daemon unavailable; `gitleaks` not installed.

| Command | Exit code | Result |
|---|---:|---|
| `go test -count=1 ./...` | 0 | All packages passed (one package has no test files: `internal/cli/telemetry`). |
| `go test -race -count=1 ./...` | 0 | All packages passed under the race detector. |
| `go vet ./...` | 0 | No findings. |
| `make fuzz-smoke` | 0 | All 24 targets passed at 10s each, including both new targets. |
| Extra fuzz targets loop (`FuzzValidateRequestSemantics`, `FuzzValidateResponseSemantics`, `FuzzRejectDuplicateKeys`, `FuzzValidateAndParseJSONRPC`, `FuzzTransportSSEReader`, `FuzzDecodeRequestBody`, `FuzzValidateFrameHeader`, `FuzzParseClientHelloSNI`) at 5s each | 0 each | All 8 passed. |
| `make security-assurance` | 0 | Passed: toolchain, source headers, deployment security, drift, `go vet`, full race tests. |
| `make check-toolchain` | 0 | `toolchain-consistency: OK (go.mod=1.26.0 Dockerfile=1.26.12)` |
| `make source-header-check` | 0 | `source-headers: OK`, `test-source-headers: OK` |
| `make check-deploy` | 0 | `deployment-security: OK` (Dockerfile, Compose, Kubernetes kustomize render, runtime config validation) |
| `make check-drift` | 0 | `security-drift: OK` |
| `make fmt-check` | 0 | `gofmt: clean` |
| `make tidy-check` | 0 | No diff. |
| `go mod verify` | 0 | `all modules verified` |
| `make staticcheck` | 2 | `staticcheck` binary not installed. |
| `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...` | 0 | No findings. |
| `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` (local Go 1.26.0) | 1 | Reported 33 reachable standard-library vulnerabilities fixed in Go `1.26.12` (govulncheck internal exit status 3). Environmental toolchain mismatch. |
| `GOTOOLCHAIN=go1.26.12 go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` | 0 | `No vulnerabilities found.` 0 reachable vulnerabilities; 1 vulnerability in required modules not called. |
| `docker info` | 1 | Docker daemon unavailable; container runtime test not run. |

Not run: `gitleaks` (not installed), live Docker container/Compose runtime, live Kubernetes cluster enforcement, and remote evidence sink tests.

---

## 8. Conclusion

One confirmed defect was found and fixed: F9.3-01, the `response_scanning.exempt_domains` bypass of immutable core prompt-injection rules, with a pre-fix failing reproduction and post-fix regression coverage. The remaining adversarial areas were validated with deterministic tests, new fuzz targets, full test/race/vet runs, existing fuzz suites, and repository security/static checks. No other confirmed implementation defects were found. Residual risk remains in the documented architectural and pattern-matching limits, and deployment runtime checks remain pending in an environment with Docker/Kubernetes runtime access.
