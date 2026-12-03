# Watchman CLI Reference

## Global Flags

- `--home <dir>`: Override the Watchman home directory (defaults to `$WATCHMAN_HOME` or `~/.watchman`).
- `--version` / `version`: Print version and build metadata.

## Exit Codes

| Code | Constant | Meaning |
|---:|---|---|
| `0` | `ExitOK` | Command succeeded |
| `1` | `ExitGeneral` | General operational or I/O failure |
| `2` | `ExitConfig` | Configuration parsing or validation failure |
| `3` | `ExitSecurity` | Security boundary termination (used by runtime enforcement phases) |
| `10` | `ExitSubprocess` | Wrapped child subprocess exited non-zero (used by MCP/sandbox phases) |

## Phase 1 Commands

### `watchman version`

Displays `Version`, `BuildDate`, `GitCommit`, and `GoVersion`.

### `watchman presets`

Prints a table of built-in presets (`NAME`, `MODE`, `DEFAULT ACTION`, `REACHABILITY`).

### `watchman generate config`

```bash
watchman generate config --list
watchman generate config --preset balanced
watchman generate config --preset strict -o watchman.yaml
```

- `--preset`: Preset name (`strict`, `balanced`, `audit`, `claude-code`, `cursor`, `generic-agent`, `hostile-model`).
- `-o, --output`: Target file path written atomically with `0600` permissions (defaults to stdout).
- `--list`: List all built-in presets.

### `watchman check`

```bash
watchman check
watchman check --config watchman.yaml
watchman check --config - < watchman.yaml
watchman check --config watchman.yaml --json
watchman check --config watchman.yaml --resolve-runtime-credentials
```

- `-c, --config`: Path to configuration YAML or `-` for stdin. When omitted, validates `config.Defaults()`.
- `--json`: Output structured JSON validation report including `raw_hash`, `canonical_policy_hash`, `warnings`, and `advisories`.
- `--resolve-runtime-credentials`: Read and permission-check referenced runtime credential files (e.g., `kill_switch.api_token_file`).
