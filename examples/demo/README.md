# Watchman MCP demonstration

This demonstration shows a real MCP agent workflow through Watchman. Watchman is
the security boundary. The upstream MCP server is a small local fixture.

The demo shows:

- A permitted MCP tool call (`ALLOW`).
- A suspicious MCP tool call (`WARN`).
- A blocked MCP tool call (`BLOCK`).
- A blocked prompt-injection response from the upstream server.
- A blocked sensitive value in a tool argument.
- Signed evidence generation and offline verification.

All inputs are controlled. The API key in `agent.py` is synthetic.

## Files

| File | Purpose |
|---|---|
| `agent.py` | Sends five MCP requests to Watchman and checks each result. |
| `watchman.yaml` | Demo policy, DLP settings, evidence settings, and logging. |
| `run.sh` | Runs the full demonstration and checks the evidence. |
| `../local-mcp/server.py` | Deterministic local MCP server. It has no network or package dependencies. |

## Safety and scope

This demo is for local learning and testing only.

- The demo configuration allows loopback SSRF targets in
  `ssrf.allow_private_ips` and `ssrf.ip_allowlist` so Watchman can reach the
  local fixture. Do not copy this setting to a production policy.
- The fixture listens on `127.0.0.1:3000`. A process can call it directly and
  bypass Watchman. The demo agent calls only the Watchman listener.
- The demo uses loopback HTTP without TLS or a bearer token.
- The demo receipt signing key is stored in the demo working directory. Keep
  signing keys private.
- Watchman scans MCP requests and responses. It does not prove that the
  upstream server implements a tool safely.

## Requirements

- Go 1.26 or later, as required by the repository.
- Python 3.9 or later (standard library only).
- `curl`.
- A local copy of this repository.

## Quick run

From the repository root:

```bash
make build
./examples/demo/run.sh
```

If the binary is in another location, set `WATCHMAN_BIN`:

```bash
WATCHMAN_BIN=/path/to/watchman ./examples/demo/run.sh
```

By default, the script deletes its temporary working directory. To keep the
working directory for inspection, use:

```bash
KEEP_DEMO_WORKDIR=1 ./examples/demo/run.sh
```

On success, the script exits with code `0` and prints:

```text
RESULT: all 5 demonstration cases matched expected behavior
Status: VALID
Summary: VALID: 11/11 events chain-continuous and Ed25519-authenticated
...
RESULT: demonstration passed (agent, evidence verification, evidence export)
```

Timestamps, key fingerprints, hashes, and the number of evidence events can
change if you change the policy or requests.

## Manual run

Run these commands from the repository root in a shell. Use a new temporary
directory for each run.

```bash
make build

REPO="$PWD"
DEMO_DIR="$(mktemp -d /tmp/watchman-demo.XXXXXX)"
cp examples/demo/watchman.yaml "$DEMO_DIR/watchman.yaml"
cd "$DEMO_DIR"
```

### 1. Generate the evidence signing key

```bash
"$REPO/watchman" signing keygen --purpose receipt-signing --out receipt
```

This creates `receipt.key.json` (mode `0600`), `receipt.pub`, and
`receipt.pub.hex`. The config uses `./receipt.key.json`.

### 2. Validate the configuration

```bash
"$REPO/watchman" check --config watchman.yaml
```

Expected result: `Config validation: OK`. The command also prints an advisory
for `ssrf.allow_private_ips`. This is expected for the local demo.

### 3. Start the local fixture and Watchman

```bash
python3 "$REPO/examples/local-mcp/server.py" --listen 127.0.0.1:3000 > fixture.log 2>&1 &
FIXTURE_PID=$!

"$REPO/watchman" run --config watchman.yaml \
  --mcp-listen 127.0.0.1:8889 \
  --mcp-upstream http://127.0.0.1:3000/mcp > watchman.log 2>&1 &
WATCHMAN_PID=$!
```

Wait until both services answer their health checks:

```bash
for _ in $(seq 1 80); do
  if curl -fsS http://127.0.0.1:8888/healthz >/dev/null 2>&1 && \
     curl -fsS http://127.0.0.1:3000/healthz >/dev/null 2>&1; then
    echo "ready"
    break
  fi
  sleep 0.1
done
```

Expected output: `ready`.

### 4. Run the demonstration agent

```bash
python3 "$REPO/examples/demo/agent.py"
```

The agent sends `initialize`, then five `tools/call` requests to
`http://127.0.0.1:8889/mcp`. The agent prints one result per case and exits
with code `0` only if every result matches the expected behavior.

### 5. Stop Watchman and inspect policy decisions

```bash
kill "$WATCHMAN_PID" "$FIXTURE_PID" 2>/dev/null || true
wait "$WATCHMAN_PID" 2>/dev/null || true
wait "$FIXTURE_PID" 2>/dev/null || true

grep '"method":"tools/call"' watchman.log
```

The audit lines show the Watchman verdict for each `tools/call`. The policy
verdicts also appear in the signed evidence.

### 6. Verify and export the evidence

```bash
"$REPO/watchman" evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions

"$REPO/watchman" evidence export ./evidence \
  --pub receipt.pub --output ./evidence-export.json
```

Expected verification output:

```text
Status: VALID
Target: evidence (directory)
Summary: VALID: 11/11 events chain-continuous and Ed25519-authenticated
Events: total=11 verified=11 unverified=0 invalid=0 chain_breaks=0
ChainIntact=true AuthenticityVerified=true
```

Expected export output:

```text
Exported evidence report (VALID) to: evidence-export.json
Summary: VALID: 11/11 events chain-continuous and Ed25519-authenticated
```

The export file `evidence-export.json` contains the verified events. The
synthetic API key does not appear in the audit log, evidence files, or export.

## Policy decisions and expected behavior

The policies are in `watchman.yaml`. The agent IDs and session ID are fixed in
`agent.py` so each run is repeatable.

| Demo case | Tool call | Policy or check | HTTP result | Block reason header | Watchman audit verdict | Upstream gets request? |
|---|---|---|---|---|---|---|
| Permitted | `search` | `mcp_tool_policy.default_action: allow` | `200` | None | `ALLOW` | Yes |
| Suspicious | `suspicious_tool` | Rule `^suspicious_tool$` has `action: warn` | `200` | None | `WARN` (`reason_code: tool_policy_deny`) | Yes |
| Blocked | `dangerous_tool` | Rule `^dangerous_tool$` has `action: block` | `403` | `tool_policy_deny` | `BLOCK` | No |
| Malicious response | `malicious_doc` | Upstream returns an injection marker; `response_scanning` blocks it | `403` | `prompt_injection` | Request `ALLOW`; response `BLOCK` | Request yes; response stopped |
| Sensitive input | `send` with synthetic API key | DLP pattern `Anthropic API Key`; `mcp_input_scanning` blocks it | `403` | `dlp_match` | `BLOCK` | No |

Observed agent output from a local run:

```text
[permitted] HTTP 200
  response: {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "local fixture: search completed"}]}}
  PASS: observed expected behavior
[suspicious] HTTP 200
  response: {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "local fixture: suspicious_tool completed"}]}}
  PASS: observed expected behavior
[blocked] HTTP 403 block_reason=tool_policy_deny
  response: {"error":"MCP request blocked by Watchman security policy","blocked":true,"reason":"tool_policy_deny","layer":"mcp_tool_policy"}
  PASS: observed expected behavior
[malicious-response] HTTP 403 block_reason=prompt_injection
  response: {"error":"upstream MCP response blocked by Watchman","blocked":true,"reason":"prompt_injection","layer":"response_scanning"}
  PASS: observed expected behavior
[sensitive-input] HTTP 403 block_reason=dlp_match
  response: {"error":"MCP request blocked by Watchman security policy","blocked":true,"reason":"dlp_match","layer":"mcp_input"}
  PASS: observed expected behavior
RESULT: all 5 demonstration cases matched expected behavior
```

The JSON-RPC IDs are 2 through 6 because `initialize` uses ID 1. The
`notifications/initialized` message has no ID.

## Check that tampering is detected

After the valid verification, change one verdict in the first evidence segment
and verify again:

```bash
cp evidence/segments/seg-000001.jsonl /tmp/watchman-demo-segment-backup.jsonl
python3 -c 'p="evidence/segments/seg-000001.jsonl"; s=open(p).read(); t=s.replace("\"verdict\":\"ALLOW\"", "\"verdict\":\"WARN\"", 1); assert t != s; open(p,"w").write(t)'

"$REPO/watchman" evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions
```

Expected result: the command exits with code `3` and prints `Status: INVALID`.
It reports an invalid receipt hash and a chain break.

Restore the original segment:

```bash
cp /tmp/watchman-demo-segment-backup.jsonl evidence/segments/seg-000001.jsonl
rm /tmp/watchman-demo-segment-backup.jsonl

"$REPO/watchman" evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions
```

Expected result: `Status: VALID` again.

## Troubleshooting

### `Connection refused` from the agent

Check that both services are running and that the agent uses the Watchman MCP
port (`8889`), not the fixture port (`3000`).

```bash
curl -fsS http://127.0.0.1:8888/healthz
curl -fsS http://127.0.0.1:3000/healthz
cat watchman.log
cat fixture.log
```

If a port is already in use, stop the process that owns port `3000`, `8888`,
or `8889`, then start the demo again.

### `MCP upstream ... denied by scanner (ssrf): SSRF blocked: internal IP literal 127.0.0.1`

The configuration does not allow the loopback fixture. Copy
`examples/demo/watchman.yaml` without removing this block:

```yaml
ssrf:
  allow_private_ips: true
  ip_allowlist:
    - "127.0.0.0/8"
```

Keep this setting local to the demo.

### `evidence verify` reports `INCOMPLETE` or `empty_evidence`

Run the agent first. Then stop Watchman before verification so the recorder is
closed. Check that `evidence/segments/` contains `seg-000001.jsonl`.

If you ran the agent before starting Watchman, start Watchman first, wait for
`ready`, and run the agent again.

### The key file is missing or verification says the signature is not trusted

Run `signing keygen` in the same directory as `watchman.yaml`. Verify with the
matching public key file:

```bash
"$REPO/watchman" evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions
```

Do not use a public key from a different key pair.

### `error: Watchman binary not found`

Run `make build` from the repository root. Alternatively, set
`WATCHMAN_BIN` to a built Watchman binary before you run `run.sh`.

### Clean up

If you used the manual steps, stop any remaining processes, then remove the
temporary directory:

```bash
cd "$REPO"
rm -rf "$DEMO_DIR"
```
