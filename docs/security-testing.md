# Security testing

This page maps the security invariants Watchman tests to the files that verify
them. It also states what the automated checks do not cover.

## Invariant coverage

| Area | Invariant | Tests |
|------|-----------|-------|
| Prompt injection | Injection patterns and tool-poison rules block or warn per policy | `internal/scanner/*_test.go`, `internal/rules/*_test.go` |
| Sensitive data | DLP findings are redacted before logs, receipts, and telemetry | `internal/scanner/dlp_test.go`, `internal/redact/*_test.go`, `internal/receipt/receipt_test.go` |
| SSRF | Metadata, loopback, and private targets are blocked; DNS rebinding is pinned | `internal/destination/*_test.go`, `internal/scanner/*_test.go`, `internal/proxy/*_test.go` |
| Redirects | Cross-origin and method-changing redirects are refused | `internal/evidence/remote/remote_test.go`, `fetch_test.go`, `internal/proxy/*_test.go` |
| WebSocket | Frame outcomes and fragment limits are enforced | `internal/wsutil/*_test.go`, `internal/proxy/*_test.go` |
| Approval / kill switch | Emergency stops take precedence over evidence and delivery failures | `internal/enforce/phase6_remote_test.go`, `internal/killswitch/killswitch_test.go` |
| Evidence integrity | Chain, truncation, gap, and tamper detection | `internal/flightrecorder/recorder_test.go`, `internal/evidence/evidence_test.go` |
| Receipts | Strict decode, canonical form, malformed Base64, key rotation | `internal/receipt/receipt_test.go`, `internal/signing/signing_test.go` |
| Remote evidence | Tampering, rollback, missing records, redirects | `internal/evidence/remote_*_test.go`, `internal/evidence/remote/*_test.go` |
| Delivery queue | Full queue, retry, crash recovery, shutdown | `internal/evidence/remote/remote_test.go`, `internal/evidence/sink/*_test.go` |
| Telemetry | Credential scrubbing, cardinality cap, auth binding | `internal/telemetry/*_test.go` |
| Configuration | Unsafe defaults and invalid combinations are rejected | `internal/config/*_test.go` |
| Filesystem | Symlink, FIFO, permission, and lock behavior | `internal/flightrecorder`, `internal/securefile`, `internal/filescan`, `internal/config` (Unix tests) |
| Shutdown | Concurrent access and graceful termination keep evidence consistent | `internal/flightrecorder/recorder_test.go`, `internal/evidence/remote/remote_test.go` |
| Deployment | Non-root, read-only rootfs, no privilege, single writer | `scripts/check-deployment-security.sh`, CI deployment job, container smoke |

New tests are added only when they assert one of these invariants. Counts are
not a goal.

## Fuzz targets

See `docs/fuzzing.md`. All 32 targets are bounded and run on pull requests
(10 s) and nightly (180 s).

## Dependency and secret scanning

- `govulncheck` fails CI on reachable vulnerabilities in the module graph and
  standard library. Run it locally with the production toolchain:
  `GOTOOLCHAIN=go1.26.12 go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...`
- `gitleaks` scans the working tree and history with default rules plus narrow
  allowlists for synthetic test fixtures (`.gitleaks.toml`).
- Scanners reduce risk; they do not prove security. A clean scan is not evidence
  that the engine is correct.

## Static analysis

- `go vet ./...` and `staticcheck ./...` are mandatory CI checks. A Staticcheck
  warning fails the workflow.
- Install Staticcheck with the official Go command using the pinned version:
  `go install honnef.co/go/tools/cmd/staticcheck@v0.8.2`
- Make sure `$(go env GOPATH)/bin` is on your `PATH`, then run `make staticcheck`
  or `staticcheck ./...`.

## Local commands

```bash
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
make tidy-check
make source-header-check
make fmt-check
make vet
make staticcheck
go test -count=1 ./...
go test -race -count=1 ./...
make fuzz-smoke
make check-toolchain
make check-deploy
docker compose config -q
kubectl kustomize deploy/kubernetes >/tmp/render.yaml
go run github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0 -strict /tmp/render.yaml
```

Cross-compilation targets: linux amd64/arm64, windows amd64, darwin amd64/arm64,
and js/wasm. Compilation is not runtime testing; no Windows or macOS runtime is
exercised in CI.

## What CI does not verify

- A live Kubernetes cluster: probes, DNS, NetworkPolicy, and storage are
  schema-checked and statically reviewed only.
- Release signing, provenance attestations, publishing, or registry pushes in
  normal CI. The release workflow handles signing and attestation on release
  tags; it still does not publish a release or push an image.
- Runtime behavior on Windows or macOS.
- Full cross-version upgrade paths.

## Reporting

A security regression should include the invariant, the failing input or
request, the expected verdict, and the fixed test. Fuzzing failures should
include the corpus file.
