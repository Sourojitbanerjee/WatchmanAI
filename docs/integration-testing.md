# End-to-End Integration Testing (Phase 11.2)

Phase 11.2 adds host-native integration tests in `internal/integration/phase11_2_e2e_test.go`.
The tests run real Watchman components: `scanner.Scanner`, `audit.Logger`,
`enforce.Engine`, `proxy.Proxy` (`/fetch`), `mcp.Inspector`,
`mcp.HTTPHandler`, the authenticated admin API, and the flight recorder plus
`evidence.VerifyPath`.

The tests do not use a fake success response or a stub enforcement adapter.
Each fixture is a local `httptest` loopback server or a temporary directory.
Secrets are synthetic test strings. Mandatory tests need no network access,
credentials, or paid services.

## Running the tests

```sh
go test -count=1 ./internal/integration
go test -v -count=1 ./internal/integration
go test -race -count=1 ./internal/integration
```

The normal CI command `go test -count=1 ./...` also runs this package. No new
workflow or CI service is required.

## Workflow matrix

| Workflow | Test | What Watchman actually does | Requirements | Limitations |
|---|---|---|---|---|
| 1. Allowed agent action | `TestPhase112AllowedAgentAction` | Real `/fetch` scans a loopback URL and fetches a fixture origin; real MCP HTTP proxy mediates a clean `tools/call` to a loopback MCP fixture. Both return 200 and the upstream fixture receives the requests. Audit records `ALLOW`. | Local loopback listener; temporary evidence key/directory; SSRF loopback allowlist enabled only for the fixture; synthetic clean input. | The origin and MCP server are local HTTP fixtures, not a real agent application or internet service. TLS interception, forward-proxy CONNECT, and external DNS are not exercised here. |
| 2. Warning action | `TestPhase112WarningAction` | An MCP tool-policy rule with action `warn` flags a `shell_exec` call. Watchman records a `WARN` audit/evidence decision, forwards the original request to the upstream fixture, and returns 200. | Same local fixture and evidence setup; MCP tool policy enabled with an explicit warn rule. | This checks the MCP warning path. Immutable core prompt-injection and core DLP patterns still block regardless of a warn setting; operator alert delivery and external SIEM behavior are not exercised. |
| 3. Prohibited action block | `TestPhase112ProhibitedActionBlocked` | A real MCP tool-policy rule blocks `delete_database`. Watchman returns 403 with `tool_policy_deny`, records `BLOCK`, and the upstream fixture receives zero requests. | MCP tool policy enabled with an explicit block rule and local evidence setup. | Policy rules are test configuration, not a real production policy set. Only the MCP HTTP boundary is exercised. |
| 4. Sensitive-data detection and redaction | `TestPhase112SensitiveDataRedaction` | A custom DLP pattern with action `redact` and `mcp_input_scanning.action = redact` detects a synthetic token. Watchman forwards a rewritten request with a redaction placeholder. The raw token is absent from the forwarded request, audit log, and all evidence files under the temporary evidence directory. | Synthetic DLP pattern; MCP redaction action; evidence fail-closed storage. | The synthetic token is intentionally test-only. Immutable core DLP patterns always block and cannot be configured to redact. Redaction is verified at the MCP HTTP boundary, not for every transport. |
| 5. Approval-required workflow | `TestPhase112ApprovalWorkflow` | An `ask` tool-policy rule creates a pending approval. The first call returns 403 with `approval_required` and `X-Watchman-Approval-ID`; upstream receives nothing. An authenticated admin API lists the pending record and grants it. A retry with the same session, agent, arguments, and approval header succeeds once with 200. Replay returns 403 with `approval_replay` and does not reach upstream. | Approvals enabled; admin bearer token configured; single-use approval state in a temporary file; fixed MCP session and agent headers for binding. | Approval is granted through the local admin HTTP API. Interactive TTY approval, expiry timing, and operator UI flows are not exercised. |
| 6. Kill-switch and containment | `TestPhase112KillSwitchAndContainment` | Authenticated admin calls enable and disable the global kill switch, then contain and release a session. Blocked MCP calls return 403 with `kill_switch` or `session_contained` and do not reach upstream; calls succeed after release. | Kill-switch admin token; containment enabled; local admin and MCP HTTP servers. | This uses in-process control state, not an OS signal, process supervisor, or network connection teardown. Container and Kubernetes deployment controls are outside this suite. |
| 7. Evidence generation and verification | `TestPhase112EvidenceGenerationAndVerification` | Allowed and DLP-blocked MCP calls write real Ed25519-signed, hash-chained receipts. After engine close, `evidence.VerifyPath` returns `VALID` with chain and authenticity checks. Tampering one segment verdict returns `INVALID`. | Generated Ed25519 receipt key pair; temporary evidence directory; `StrictPermissions`; real flight recorder. | Evidence is generated by the in-process MCP HTTP path. Remote evidence forwarding, long-term retention, pruning, and operator export workflows are covered elsewhere and not re-tested here. |
| 8. Invalid or malicious tool response | `TestPhase112InvalidAndMaliciousToolResponse` | A loopback MCP fixture returns a prompt-injection tool result and then malformed JSON-RPC. Watchman response inspection blocks both with 403, records `BLOCK`, and the malicious text does not reach the client. | Response scanning set to `block`; local loopback MCP fixture; real inspector and MCP HTTP handler. | This covers HTTP JSON-RPC MCP responses only. SSE streaming responses, WebSocket frames, and every malformed JSON edge case are covered by separate existing tests. |

All tests use `t.TempDir()`, `httptest.NewServer` on loopback, synthetic
secrets, and per-test engine/server instances. They are safe to run in
parallel and have no dependency on the host network, Docker, `cosign`, or
agent applications.
