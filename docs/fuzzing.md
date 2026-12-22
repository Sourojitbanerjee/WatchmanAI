# Fuzzing

Watchman fuzzes parsers and trust boundaries with Go's native fuzzing. Targets
exist for receipts, evidence, configuration, remote records, admin API decoding,
URLs, normalization, scanner decoding, MCP, WebSocket fragments, seed phrases,
media metadata, and sessions.

There are 32 fuzz targets. All 32 run in pull request smoke checks, the nightly
schedule, and the local smoke target.

## Targets

| Package | Target | Boundary |
|---------|--------|----------|
| `internal/receipt` | `FuzzReceiptDecodeAndVerify` | Receipt JSON, canonical form, signature |
| `internal/evidence` | `FuzzVerifyBytes` | Evidence verification entry point |
| `internal/evidence/remote` | `FuzzParseRecordsAndCompare` | Remote records and local/remote comparison |
| `internal/config` | `FuzzConfigLoad` | YAML configuration parsing and validation |
| `internal/enforce` | `FuzzAdminAPIDecoding` | Admin API request bodies |
| `internal/approval` | `FuzzApprovalBindingDigest` | Approval binding/payload canonical digests |
| `internal/destination` | `FuzzDestinationParsingAndDomain` | URL/host parsing and IDNA |
| `internal/normalize` | `FuzzNormalizeForDLPAndMatching` | Normalization before DLP matching |
| `internal/scanner` | `FuzzScanURLAndResponse` | URL and response scanning |
| `internal/scanner` | `FuzzDecodeEncodings` | Encoded payload decoding |
| `internal/scanner` | `FuzzContentEntropy` | Content entropy tokenization bounds |
| `internal/scanner` | `FuzzKeccak256` | Local legacy Keccak-256 hashing (arbitrary lengths, no panic) |
| `internal/httpstream` | `FuzzSSEReader` | Bounded SSE parsing |
| `internal/jsonscan` | `FuzzRejectDuplicateKeys` | Duplicate JSON key rejection |
| `internal/mcp` | `FuzzInspectMCPAndA2A` | MCP/A2A message inspection |
| `internal/mcp` | `FuzzMCPListenerInputValidation` | MCP HTTP listener Host/Origin/auth validation helpers |
| `internal/mcp/jsonrpc` | `FuzzValidateAndParseJSONRPC` | MCP JSON-RPC validation and parsing |
| `internal/mcp/transport` | `FuzzTransportSSEReader` | MCP transport SSE reader |
| `internal/wsutil` | `FuzzFragmentProcess` | WebSocket fragment reassembly |
| `internal/wsutil` | `FuzzValidateFrameHeader` | WebSocket frame header validation |
| `internal/seedprotect` | `FuzzDetectSeedPhrase` | Seed-phrase detection |
| `internal/media` | `FuzzStripMetadata` | Media metadata stripping |
| `internal/session` | `FuzzSessionStore` | Session store inputs |
| `internal/network` | `FuzzHostnameValidation` | Hostname validation |
| `internal/network` | `FuzzIPClassification` | IP address classification and embedded IPv4 forms |
| `internal/network` | `FuzzDNSAnswerProcessing` | DNS answer parsing and validation |
| `internal/network` | `FuzzPolicyEvaluation` | Address policy evaluation |
| `internal/protocol` | `FuzzValidateRequestSemantics` | HTTP request framing and semantics |
| `internal/protocol` | `FuzzValidateResponseSemantics` | HTTP response framing and semantics |
| `internal/proxy` | `FuzzRedirectDestinationValidation` | Redirect destination validation |
| `internal/proxy` | `FuzzParseClientHelloSNI` | TLS ClientHello SNI parsing |
| `internal/responseencoding` | `FuzzDecodeRequestBody` | Response body decoding |

Each target seeds a few valid and malformed inputs with `f.Add`. There are no
checked-in corpus directories yet; failing inputs are added under
`<package>/testdata/fuzz/<Target>/`.

## Schedule

| Run | Duration | Where |
|-----|----------|-------|
| Pull request / main | 10 s per target, sequential (32 targets) | `.github/workflows/ci.yml` (`fuzz-smoke`) |
| Nightly | 180 s per target, 4 in parallel (32 targets) | `.github/workflows/fuzz-scheduled.yml` |
| Local | 10 s per target | `make fuzz-smoke` |

CI never starts an open-ended fuzz process. Every run has a fixed `-fuzztime`
and a job timeout.

## Reproduce a failure

A failing run writes the minimal input to
`<package>/testdata/fuzz/<Target>/<hash>`. Reproduce it as a normal test:

```bash
go test ./internal/config -run 'FuzzConfigLoad/<hash>'
```

Or replay the corpus while fuzzing:

```bash
go test ./internal/config -run '^$' -fuzz '^FuzzConfigLoad$'
```

Commit the failing input with the fix. The corpus file is the regression test.
CI uploads the corpus as an artifact on failure and keeps it for 14 days (30 for
nightly). Do not delete corpus entries.

## Determinism and limits

- Failures are deterministic for a given input; coverage progress varies by seed
  and worker count, so a single smoke run can pass while a longer run finds a
  bug. That is why the nightly run exists.
- Each target bounds work: `FuzzConfigLoad` skips inputs over 64 KiB. Other
  targets rely on existing parser limits. No target writes files or opens
  sockets.
- `GOMAXPROCS` and memory are capped by the runner defaults; jobs have
  `timeout-minutes` limits.

## Adding a target

1. Target a parser or trust boundary, not an entire service.
2. Seed one valid and one malformed input.
3. Keep the invariant explicit (no panic, bounded output, stable canonical
   form); fail the test when it is violated.
4. Add the target to `Makefile` (`fuzz-smoke`), `.github/workflows/ci.yml`, and
   `.github/workflows/fuzz-scheduled.yml`.
5. Document it in the table above.
