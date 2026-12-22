# Common Failure Explanations

This page explains the block reasons, exit codes, and evidence statuses that
Watchman returns.

## HTTP block response headers

When Watchman blocks an HTTP request or MCP message, the response includes:

| Header | Meaning |
|---|---|
| `X-Watchman-Block-Reason` | Short reason code |
| `X-Watchman-Block-Reason-Layer` | Security layer that made the decision |
| `X-Watchman-Block-Reason-Retry` | Whether a retry can help, for example `never` |
| `X-Watchman-Block-Reason-Severity` | Finding severity, for example `critical` |
| `X-Watchman-Block-Reason-Version` | Header format version |

The JSON body has this shape:

```json
{"error":"MCP request blocked by Watchman security policy","blocked":true,"reason":"tool_policy_deny","layer":"mcp_tool_policy"}
```

## Block and failure reasons

### `tool_policy_deny`

Cause: an `mcp_tool_policy` rule matched a tool call and the action is `block`,
or the default action is `block` and no allow rule matched.

The tool call is not sent to the upstream server.

Action: review the rule in `mcp_tool_policy.rules`. Change the policy only if
the tool is approved for the agent.

### `prompt_injection`

Cause: a response pattern in `response_scanning` matched text in the response,
or MCP tool scanning found a poisoning pattern.

For the demonstration fixture, a tool response contains an instruction
override. Watchman blocks the response and does not return it to the agent.

Action: inspect the upstream response. Do not weaken `response_scanning`
without understanding the source.

### `dlp_match`

Cause: DLP found a credential, token, secret, card number, or other sensitive
value.

With `mcp_input_scanning.action: block`, the request is not sent upstream. The
matched value is redacted from logs and evidence.

Action: remove the secret from the argument or URL. If the value is a false
positive, adjust custom DLP patterns or `exempt_domains` for that pattern.

### `ssrf_metadata`

Cause: the URL targets a cloud metadata address. This is an immutable safety
floor. The block applies even when private IPs are allowed.

Observed example:

```bash
./watchman explain http://169.254.169.254/latest/meta-data/
```

Result: `Verdict: BLOCKED`, exit code `3`.

Action: do not fetch metadata endpoints. There is no configuration override for
this safety floor.

### `approval_required`

Cause: a policy rule uses `action: ask`, approvals are enabled, and no valid
approval exists yet.

Watchman returns HTTP `403` and the header `X-Watchman-Approval-ID` (header
names are case-insensitive).

Action: review the request, then grant the approval with
`watchman approve grant <id>`. Retry the request with the same approval ID.
An approval is single-use.

### `approval_replay`

Cause: the request reused an approval ID that was already consumed.

Action: request a new approval for the new call. Do not reuse approval IDs.

### `kill_switch`

Cause: a global, agent, or session kill switch is active. A configuration with
`kill_switch.enabled: true` starts in global deny-all mode.

Action: check `watchman killswitch status`, confirm the cause, then run
`watchman killswitch deactivate --scope ... --target ...`.

### `session_contained`

Cause: runtime containment is active for the session or agent.

A `soft` containment blocks configured or sensitive actions. A `hard`
containment can block all actions for the target.

Action: check `watchman contain list`, then run `watchman contain release`.

## Health failures

`watchman health` returns:

| Exit code | Meaning |
|---:|---|
| `0` | Ready or live |
| `1` | Not ready |
| `2` | Configuration invalid |

Readiness checks:

- **evidence_storage**: directory exists, mode `0700`, and a short-lived
  `0600` write probe succeeds.
- **signing_key**: the configured Ed25519 key loads for `receipt-signing`.
- **remote_delivery**: under `fail_closed`, the queue is readable and below
  `max_queue_depth`.
- **telemetry**: warns when a metrics listener is configured.

## Evidence verification statuses

`watchman evidence verify` reports one status:

| Status | Meaning | Typical action |
|---|---|---|
| `VALID` | Chain is continuous and all required signatures verify | None |
| `INVALID` | Hash mismatch, signature failure, chain break, or sequence gap | Restore from backup. Do not edit evidence. |
| `INCOMPLETE` | Evidence is missing, partial, or the recorder is still open | Stop the writer and verify a complete directory. |
| `UNTRUSTED` | The public key is missing or does not match the signing key | Use the matching public key with `--pub`. |
| `UNSUPPORTED` | Evidence format version is not supported by this binary | Use a compatible Watchman version. |

Observed tamper check from the demonstration: after one verdict is changed,
verification exits with code `3`, prints `Status: INVALID`, and reports two
anomalies: a receipt hash mismatch and a sequence gap.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success, or input allowed |
| `1` | Operational failure, findings detected, or test vector failure |
| `2` | Configuration, argument, or uninspectable input error |
| `3` | Security policy block or verification failure |
| `10` | Wrapped subprocess error |

## Further help

See [Troubleshooting](troubleshooting.md) for fixes by symptom.
