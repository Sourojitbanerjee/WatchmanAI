# Integration Examples

This page shows tested examples for common integration paths. Run the commands
from the repository root with a built `./watchman` binary.

For a self-contained full demonstration, use
[`examples/demo/README.md`](../examples/demo/README.md).

## Prepare a local test configuration

The examples below use the quick-start policy. It allows loopback targets so
Watchman can reach the local fixture. Do not use this policy in production.

```bash
REPO="$PWD"
WORK="$(mktemp -d /tmp/watchman-integration.XXXXXX)"
cp examples/quickstart/watchman.yaml "$WORK/watchman.yaml"
cd "$WORK"
"$REPO/watchman" signing keygen --purpose receipt-signing --out receipt
"$REPO/watchman" check --config watchman.yaml
```

Start the local fixture in one terminal:

```bash
python3 "$REPO/examples/local-mcp/server.py" --listen 127.0.0.1:3000
```

The fixture provides `/resource`, `/healthz`, and `/mcp`.

## 1. HTTP fetch proxy

Start Watchman with the proxy listener:

```bash
"$REPO/watchman" run --config watchman.yaml --listen 127.0.0.1:8888
```

Fetch an allowed URL:

```bash
curl -sS "http://127.0.0.1:8888/fetch?url=http://127.0.0.1:3000/resource"
```

Observed response:

```json
{"url":"http://127.0.0.1:3000/resource","status":200,"content_type":"text/plain; charset=utf-8","content":"local fixture origin response\n"}
```

Fetch a metadata URL:

```bash
curl -sS -i "http://127.0.0.1:8888/fetch?url=http://169.254.169.254/latest/meta-data/"
```

Observed result:

```text
HTTP/1.1 403 Forbidden
X-Watchman-Block-Reason: ssrf_metadata
X-Watchman-Block-Reason-Layer: ssrf_metadata
X-Watchman-Block-Reason-Retry: never
X-Watchman-Block-Reason-Severity: critical
X-Watchman-Block-Reason-Version: 1

{"error":"fetch blocked by Watchman security policy","blocked":true,"reason":"ssrf_metadata","layer":"ssrf_metadata"}
```

## 2. Forward HTTP proxy

Start Watchman with the forward proxy enabled:

```bash
"$REPO/watchman" run --config watchman.yaml --listen 127.0.0.1:18888 --forward
```

Send a request through the proxy:

```bash
curl -sS -x http://127.0.0.1:18888 http://127.0.0.1:3000/resource
```

Observed response:

```text
local fixture origin response
```

For HTTPS, use the `CONNECT` proxy with the same address. Full HTTPS content
inspection requires `tls_interception.enabled: true` and a trusted local CA.
See [CLI Reference](cli.md) for `watchman tls`.

## 3. MCP HTTP listener

Start Watchman with an MCP listener in front of the fixture:

```bash
"$REPO/watchman" run --config watchman.yaml \
  --mcp-listen 127.0.0.1:8889 \
  --mcp-upstream http://127.0.0.1:3000/mcp
```

Send an MCP `tools/call` for a blocked tool:

```bash
curl -sS -i http://127.0.0.1:8889/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dangerous_tool","arguments":{}}}'
```

Observed result: HTTP `403`, header `X-Watchman-Block-Reason: tool_policy_deny`,
and the upstream server is not called.

Send `search` instead to get HTTP `200` with the fixture response. The complete
five-case flow is in the [MCP demonstration](../examples/demo/README.md).

## 4. MCP stdio proxy

Send two MCP messages to a stdio server through Watchman:

```bash
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dangerous_tool","arguments":{}}}' \
  | "$REPO/watchman" mcp proxy --config watchman.yaml -- \
    python3 "$REPO/examples/local-mcp/server.py" --stdio
```

Observed result: the allowed response is returned. The blocked tool call returns
a JSON-RPC error with code `-32001`.

## 5. MCP proxy with signed evidence

Start a standalone MCP HTTP reverse proxy and record evidence:

```bash
"$REPO/watchman" mcp proxy --config watchman.yaml \
  --listen 127.0.0.1:8890 \
  --upstream http://127.0.0.1:3000/mcp \
  --agent docs-mcp-agent \
  --evidence-dir ./evidence \
  --evidence-key ./receipt.key.json \
  --evidence-fail-policy fail_closed
```

Send allowed and blocked requests as in the HTTP listener example. Allowed
`search` returns HTTP `200`; `dangerous_tool` returns HTTP `403`. Then stop the
proxy and verify the evidence:

```bash
"$REPO/watchman" evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions
```

Observed result: `Status: VALID`.

## 6. Record and verify evidence manually

Record a signed receipt:

```bash
"$REPO/watchman" evidence record --config watchman.yaml \
  --storage-path ./evidence-manual --key ./receipt.key.json \
  --agent agent-1 --session sess-1 --transport mcp_stdio \
  --operation tools/call:read_file --target read_file \
  --verdict BLOCK --outcome blocked --reason-code mcp_tool_denied \
  --reason "denied unsafe path" --json
```

Inspect system status and delivery state:

```bash
"$REPO/watchman" evidence status --config watchman.yaml --storage-path ./evidence-manual --pub receipt.pub
"$REPO/watchman" evidence sinks --config watchman.yaml
"$REPO/watchman" evidence delivery-status --config watchman.yaml
```

## 7. Approvals with the admin API

Edit `watchman.yaml`. Add the `approvals`, `kill_switch`, and `containment`
blocks. Add the `ask_tool` rule to the existing `mcp_tool_policy.rules` list
so the file has one `mcp_tool_policy` key:

```yaml
approvals:
  enabled: true
  state_file: ./approvals.json

kill_switch:
  enabled: false
  listen: 127.0.0.1:8081
  api_token_file: ./admin_token

containment:
  enabled: true
```

```yaml
mcp_tool_policy:
  enabled: true
  default_action: allow
  rules:
    - tool: "^ask_tool$"
      action: ask
      reason: "operator review required"
    - tool: "^dangerous_tool$"
      action: block
      reason: "destructive tool is blocked by the example policy"
    - tool: "^suspicious_tool$"
      action: warn
      reason: "suspicious tool is allowed with a warning"
```

Create the token file:

```bash
openssl rand -hex 32 > admin_token
chmod 600 admin_token
```

Start Watchman with the MCP listener. A call to `ask_tool` returns HTTP `403`
with reason `approval_required` and the header `X-Watchman-Approval-ID`.

List and grant the approval:

```bash
"$REPO/watchman" approve list --config watchman.yaml --api-url http://127.0.0.1:8081 --token-file ./admin_token
"$REPO/watchman" approve grant <approval-id> --config watchman.yaml \
  --api-url http://127.0.0.1:8081 --token-file ./admin_token \
  --approver secops@local --reason "reviewed payload"
```

Retry the request with the header `X-Watchman-Approval-ID: <approval-id>`.
Observed result: HTTP `200`. Reusing the same approval returns HTTP `403` with
reason `approval_replay`.

## 8. Kill switch and containment

Activate the global kill switch:

```bash
"$REPO/watchman" killswitch activate --scope global \
  --config watchman.yaml --api-url http://127.0.0.1:8081 --token-file ./admin_token \
  --reason "emergency stop"
```

Requests then return HTTP `403` with reason `kill_switch`. Deactivate it:

```bash
"$REPO/watchman" killswitch deactivate --scope global \
  --config watchman.yaml --api-url http://127.0.0.1:8081 --token-file ./admin_token
```

Apply and release containment:

```bash
"$REPO/watchman" contain apply --scope session --target docs-contained \
  --tier soft --duration 10m --reason "tool spike" \
  --config watchman.yaml --api-url http://127.0.0.1:8081 --token-file ./admin_token
"$REPO/watchman" contain list --config watchman.yaml \
  --api-url http://127.0.0.1:8081 --token-file ./admin_token
"$REPO/watchman" contain release --scope session --target docs-contained \
  --reason "verified clean" \
  --config watchman.yaml --api-url http://127.0.0.1:8081 --token-file ./admin_token
```

While contained, requests for that session return HTTP `403` with reason
`session_contained`.

## 9. Local TLS CA

Create a local ECDSA P-256 CA:

```bash
"$REPO/watchman" tls init --out ./tls --org "Watchman Local CA"
"$REPO/watchman" tls show-ca --cert ./tls/ca.pem
```

`tls init` writes `tls/ca.pem` and `tls/ca-key.pem`. Set
`tls_interception.ca_cert_path` and `tls_interception.ca_key_path` to those
files only when you need HTTPS content inspection.

## Clean up

Stop the fixture and Watchman, then return to the repository and remove the
temporary directory:

```bash
cd "$REPO"
rm -rf "$WORK"
```
