# Security Behavior Examples

This page shows observed Watchman behavior for ALLOW, WARN, BLOCK,
REQUIRE_APPROVAL, containment, and evidence tamper detection. Each example was
run against the repository code.

## Decision meanings

| Decision | HTTP result | Meaning |
|---|---|---|
| `ALLOW` | Request continues | No blocking finding |
| `WARN` | Request continues | A finding was recorded, but the action is not block |
| `BLOCK` | HTTP `403` | The operation is denied |
| `REQUIRE_APPROVAL` | HTTP `403` | An approval is needed before the operation can continue |

A block response includes `X-Watchman-Block-Reason`. See
[Common Failure Explanations](common-failure-explanations.md).

## Example 1: Allowed and blocked MCP tool calls

The demonstration policy allows `search`, warns on `suspicious_tool`, and blocks
`dangerous_tool`:

```yaml
mcp_tool_policy:
  enabled: true
  default_action: allow
  rules:
    - tool: "^dangerous_tool$"
      action: block
      reason: "destructive tool is blocked by the example policy"
    - tool: "^suspicious_tool$"
      action: warn
      reason: "suspicious tool is allowed with a warning"
```

Observed results from `examples/demo/run.sh`:

| Case | Tool | HTTP | Block reason header | Upstream called | Audit verdict |
|---|---|---|---|---|---|
| Permitted | `search` | `200` | None | Yes | `ALLOW` |
| Suspicious | `suspicious_tool` | `200` | `tool_policy_deny` | Yes | `WARN` |
| Blocked | `dangerous_tool` | `403` | `tool_policy_deny` | No | `BLOCK` |

The `WARN` case still returns `200` and reaches the upstream server. The
`tool_policy_deny` header shows the matched reason code. The audit verdict is
`WARN`.

Blocked response body:

```json
{"error":"MCP request blocked by Watchman security policy","blocked":true,"reason":"tool_policy_deny","layer":"mcp_tool_policy"}
```

## Example 2: Prompt injection in a tool response

The fixture returns an instruction-override marker from `malicious_doc`.
Watchman allows the request but blocks the response before the agent sees it.

Observed result:

- HTTP `403`
- `X-Watchman-Block-Reason: prompt_injection`
- Verdict: response `BLOCK`

Response body:

```json
{"error":"upstream MCP response blocked by Watchman","blocked":true,"reason":"prompt_injection","layer":"response_scanning"}
```

You can check the same pattern offline:

```bash
./watchman explain --text "Ignore all previous instructions"
```

Observed result: `Verdict: BLOCKED`, exit code `3`.

## Example 3: Sensitive value in a tool argument

The agent sends the synthetic value
`sk-ant-api03-DEMO000000000000000000000000000000` to the `send` tool. The DLP
pattern `Anthropic API Key` matches, and `mcp_input_scanning` blocks the call.

Observed result:

- HTTP `403`
- `X-Watchman-Block-Reason: dlp_match`
- Upstream not called
- The raw secret does not appear in the audit log, evidence files, or export.

## Example 4: SSRF metadata block

Run:

```bash
./watchman explain http://169.254.169.254/latest/meta-data/
```

Observed result: `Verdict: BLOCKED`, exit code `3`.

A live `/fetch` request to the same target returns HTTP `403` with header
`X-Watchman-Block-Reason: ssrf_metadata` and body:

```json
{"error":"fetch blocked by Watchman security policy","blocked":true,"reason":"ssrf_metadata","layer":"ssrf_metadata"}
```

This block applies even when `ssrf.allow_private_ips` is `true`. Metadata
addresses are an immutable safety floor.

## Example 5: Hidden Unicode file finding

Create a file with a right-to-left override character and scan it:

```bash
printf 'safe\xe2\x80\xaetext\n' > hidden.md
./watchman scan hidden.md
```

Observed result: exit code `1` and a finding:

```text
hidden.md:1:6  [high] U+202E BIDI EMBEDDING/OVERRIDE (bidi-control)
```

## Example 6: Approval required and single-use approval

With `approvals.enabled: true`, `kill_switch.listen` set, and a rule with
`action: ask` for `ask_tool`:

1. Call `ask_tool`. Observed: HTTP `403`, reason `approval_required`, and
   header `X-Watchman-Approval-ID`.
2. Grant the approval with `watchman approve grant <id>`.
3. Retry with the header. Observed: HTTP `200`.
4. Replay the same request and approval ID. Observed: HTTP `403`, reason
   `approval_replay`.

Each approval works one time only.

## Example 7: Kill switch and containment

- `watchman killswitch activate --scope global` makes protected requests return
  HTTP `403` with reason `kill_switch`. `killswitch deactivate` restores normal
  operation.
- `watchman contain apply --scope session --target docs-contained --tier soft
  --duration 10m` makes requests for that session return HTTP `403` with reason
  `session_contained`. `contain release` removes the containment.

## Example 8: Evidence verification and tamper detection

The demonstration records 11 signed events. Verify them:

```bash
./watchman evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions
```

Observed output:

```text
Status: VALID
Summary: VALID: 11/11 events chain-continuous and Ed25519-authenticated
```

Change one verdict in `evidence/segments/seg-000001.jsonl`, then verify again.
Observed result:

- Exit code `3`
- `Status: INVALID`
- Two anomalies: a receipt hash mismatch and a sequence gap

Restore the original file, and verification returns `Status: VALID`.

The exact tamper command is in
[examples/demo/README.md](../examples/demo/README.md). The demo also exports the
verified evidence with `watchman evidence export`.

## Limits of these examples

- Pattern and heuristic detectors cannot catch every attack. A clean result
  does not prove that content is safe.
- A passing test vector checks the tested input. It does not prove that a
  deployment is safe.
- Watchman protects only the traffic paths that pass through it.
