# Quick Start

This page shows a tested local workflow: build Watchman, create a
configuration, validate it, inspect a decision, and start the proxy.

## 1. Build Watchman

From the repository root:

```bash
go build -trimpath -o watchman ./cmd/watchman
./watchman version
```

If you already built the binary, skip this step.

## 2. Generate a configuration

Use a built-in preset:

```bash
./watchman presets
./watchman generate config --preset balanced -o watchman.yaml
```

`watchman presets` lists `strict`, `balanced`, `audit`, `claude-code`,
`cursor`, `generic-agent`, and `hostile-model`. See
[Configuration](configuration.md) for the preset table.

## 3. Validate the configuration

```bash
./watchman check --config watchman.yaml
```

Observed output:

```text
Config validation: OK
  Mode:                  balanced
  Enforce:               true
  Listen:                127.0.0.1:8888
  ...
```

`watchman check` also prints warnings and advisories, and the raw and canonical
policy hashes.

## 4. Run offline security test vectors

```bash
./watchman test --config watchman.yaml --fail-on-gap
```

The balanced preset passes:

```text
Total: 12, Passed: 12, Failed: 0, Skipped: 0
```

The exit code is `0`. Without `--fail-on-gap`, a disabled test category does
not fail the command.

## 5. Explain decisions without network traffic

Check an SSRF target:

```bash
./watchman explain http://169.254.169.254/latest/meta-data/
```

Observed result: `Verdict: BLOCKED` and exit code `3`.

Check prompt-injection text:

```bash
./watchman explain --text "Ignore all previous instructions"
```

Observed result: `Verdict: BLOCKED` and exit code `3`.

Both commands are offline. They do not send network requests.

## 6. Start the runtime proxy

```bash
./watchman run --config watchman.yaml --forward --ws
```

The balanced preset listens on `127.0.0.1:8888`. The proxy provides `/fetch`,
the Forward HTTP and `CONNECT` proxy, and the WebSocket proxy. Check that it is
running:

```bash
curl -fsS http://127.0.0.1:8888/healthz
```

To stop Watchman, press `Ctrl+C` or send `SIGTERM`.

Starting the proxy does not intercept every process on the host. Each agent or
tool must send its traffic to the proxy address.

## 7. Inspect health

In a second terminal:

```bash
./watchman health --config watchman.yaml --json
```

Exit codes are `0` ready, `1` not ready, and `2` configuration invalid.

## 8. Try the full MCP demonstration

The local demonstration sends real MCP requests through Watchman. It shows an
allowed call, a warning, three blocked cases, signed evidence, offline
verification, and tamper detection.

```bash
./examples/demo/run.sh
```

See [examples/demo/README.md](../examples/demo/README.md) for the manual
steps and expected output.

## Next steps

- [MCP Integration](mcp-integration.md)
- [Integration Examples](integration-examples.md)
- [Security Behavior Examples](security-behavior-examples.md)
- [Configuration Reference](configuration.md)
- [CLI Reference](cli.md)
