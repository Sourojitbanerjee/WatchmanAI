# MCP Integration

Watchman can inspect and mediate Model Context Protocol (MCP) traffic. It
inspects requests from the agent, responses from the MCP server, tool lists,
and tool arguments.

The supported mediation paths are:

- MCP over standard input and output (stdio), as a subprocess proxy.
- MCP Streamable HTTP or SSE, through an HTTP reverse listener.
- MCP Streamable HTTP or SSE, as a bridge to an upstream URL.
- MCP over WebSocket, as a bridge to an upstream URL.
- MCP JSON-RPC messages on standard input, for offline scanning.

## Configure MCP inspection

The relevant configuration sections are:

| Section | Purpose |
|---|---|
| `mcp_input_scanning` | Scan outbound tool arguments. `enabled` defaults to `true`. |
| `mcp_tool_scanning` | Scan tool definitions and responses for poisoning and drift. `enabled` defaults to `true`. |
| `mcp_tool_policy` | Allow, warn, or block specific tools. Disabled by default. |
| `response_scanning` | Scan tool responses for prompt injection. Enabled by default. |
| `dlp` | Scan arguments and responses for secrets. Enabled by default. |
| `mcp_session_binding` | Bind a session to a tool baseline. Disabled by default. |
| `tool_chain_detection` | Detect risky sequences of tool calls. Disabled by default. |

A small local policy is in `examples/quickstart/watchman.yaml`. It allows
`search`, warns on `suspicious_tool`, and blocks `dangerous_tool`.

## Offline scan of MCP responses

Send newline-delimited JSON-RPC responses to standard input:

```bash
./watchman mcp scan --config watchman.yaml --json < responses.jsonl
```

A blocked response exits with code `3`.

## Proxy a stdio MCP server

Start a local MCP server as a child process and mediate its stdio traffic:

```bash
./watchman mcp proxy --config watchman.yaml -- \
  python3 examples/local-mcp/server.py --stdio
```

The first argument after `--` is the server command. The proxy starts the
server, forwards JSON-RPC messages, and applies policy to both directions.

For a stdio server that uses a package launcher:

```bash
./watchman mcp proxy --config watchman.yaml -- \
  npx -y @modelcontextprotocol/server-filesystem /tmp
```

Relevant flags:

- `--upstream <url>`: use an HTTP(S) or WS(S) upstream instead of a subprocess.
- `--listen <addr>`: open an HTTP reverse listener and forward to `--upstream`.
- `--header "Key: Value"`: add a header to upstream requests. You can repeat it.
- `--agent <id>`: set the agent identity for policy and evidence.
- `--session-binding`: enforce the per-session tools/list baseline.
- `--require-init`: reject non-initialize calls before initialize completes.
- `--sandbox` and `--workspace <dir>`: enable OS workspace isolation for a
  supervised subprocess.
- `--evidence-dir`, `--evidence-key`, `--evidence-fail-policy`: record signed
  evidence during the proxy session.

## HTTP reverse listener with `watchman run`

The runtime can host an MCP Streamable HTTP listener next to the network proxy:

```bash
./watchman run --config examples/quickstart/watchman.yaml \
  --mcp-listen 127.0.0.1:8889 \
  --mcp-upstream http://127.0.0.1:3000/mcp
```

Send MCP requests to `http://127.0.0.1:8889/mcp`. Watchman forwards allowed
requests to the upstream server on port `3000`.

Relevant flags:

- `--mcp-allowed-hosts` and `--mcp-allowed-origins` accept extra Host and Origin
  values. IP literals, `localhost`, and configured origins are accepted.
- `--mcp-auth-token-file` sets a bearer token. It is required for a non-loopback
  listener.

## Run the full demonstration

The demonstration fixture runs on `127.0.0.1:3000` and the agent sends requests
to the Watchman listener on `127.0.0.1:8889`:

```bash
make build
./examples/demo/run.sh
```

Observed cases:

| Case | Result |
|---|---|
| `search` | HTTP `200`, `ALLOW` |
| `suspicious_tool` | HTTP `200`, `WARN`, header `X-Watchman-Block-Reason: tool_policy_deny` |
| `dangerous_tool` | HTTP `403`, reason `tool_policy_deny`, upstream not called |
| `malicious_doc` | HTTP `403`, reason `prompt_injection`, response blocked |
| `send` with a synthetic key | HTTP `403`, reason `dlp_match` |

The demo verifies 11 evidence events and shows tamper detection. See
[examples/demo/README.md](../examples/demo/README.md).

The demo configuration allows loopback SSRF targets for the local fixture. Do
not copy that setting to production.

## Tool policy and baselines

A tool policy rule matches a tool name, an argument key, an argument type, or
argument values. Example:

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

See [Configuration](configuration.md) for all rule fields. The tested example
policy is in `examples/quickstart/watchman.yaml`.

To persist and review a tool baseline, enable `mcp_tool_policy` with a
`quarantine_dir` and set `mcp_tool_scanning.persist_baseline: true`. Then run:

```bash
./watchman mcp baseline status --config watchman.yaml
./watchman mcp baseline approve --config watchman.yaml \
  --input tools-list.json --target http://127.0.0.1:3000/mcp
```

`baseline approve` writes an approved baseline into the quarantine directory.
The tested output was:

```text
approved 1 tool definitions into quarantine/...
```

`baseline status` then reports `seeded: true`.

## Block response format

An HTTP MCP block returns status `403`. The JSON body contains the error,
`blocked: true`, the reason, and the layer. Example from the local fixture:

```json
{"error":"MCP request blocked by Watchman security policy","blocked":true,"reason":"tool_policy_deny","layer":"mcp_tool_policy"}
```

Response headers include:

- `X-Watchman-Block-Reason`
- `X-Watchman-Block-Reason-Layer`
- `X-Watchman-Block-Reason-Retry`
- `X-Watchman-Block-Reason-Severity`
- `X-Watchman-Block-Reason-Version`

For a blocked stdio response, Watchman returns a JSON-RPC error with code
`-32001`.

## Security notes

- Watchman inspects MCP traffic that passes through it. A client that connects
  directly to the upstream server bypasses Watchman.
- Prompt-injection and tool-poisoning detection use patterns and heuristics.
  They do not prove that an upstream tool is safe.
- See [Common Failure Explanations](common-failure-explanations.md) for each
  block reason.
