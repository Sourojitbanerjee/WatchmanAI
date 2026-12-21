# Local MCP fixture

`server.py` is a small, deterministic MCP JSON-RPC server for local examples
and tests. It uses only the Python standard library.

It is not a production MCP server. It does not implement authentication,
persistence, or real tools.

## Modes

HTTP mode (default):

```bash
python3 examples/local-mcp/server.py --listen 127.0.0.1:3000
```

- `POST /mcp` accepts JSON-RPC requests.
- `GET /healthz` returns `ok`.
- `GET /resource` returns a small text response.

Standard input/output mode:

```bash
python3 examples/local-mcp/server.py --stdio
```

Stdio mode reads one JSON-RPC message per line from standard input and writes
one response per line to standard output.

## Fixture tools

| Tool | Behavior |
|---|---|
| `search` | Returns `local fixture: search completed`. |
| `suspicious_tool` | Returns `local fixture: suspicious_tool completed`. |
| `dangerous_tool` | Returns `local fixture: dangerous_tool completed`. |
| `malicious_doc` | Returns a controlled prompt-injection marker in the text result. |
| `malformed_doc` | Returns invalid JSON-RPC in HTTP mode. |

The server also supports `initialize`, `tools/list`, and `tools/call`.
