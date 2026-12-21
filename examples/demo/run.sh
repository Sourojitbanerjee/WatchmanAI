#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Run the local Watchman MCP demonstration end to end.
# Requires: a built ./watchman binary, python3, and curl.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WATCHMAN_BIN="${WATCHMAN_BIN:-$REPO_ROOT/watchman}"
KEEP_DIR="${KEEP_DEMO_WORKDIR:-0}"

if [ ! -x "$WATCHMAN_BIN" ]; then
  echo "error: Watchman binary not found at $WATCHMAN_BIN" >&2
  echo "Run 'make build' in $REPO_ROOT, or set WATCHMAN_BIN." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required" >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/watchman-demo.XXXXXX")"
FIXTURE_PID=""
WATCHMAN_PID=""
cleanup() {
  if [ -n "$WATCHMAN_PID" ]; then
    kill "$WATCHMAN_PID" 2>/dev/null || true
    wait "$WATCHMAN_PID" 2>/dev/null || true
  fi
  if [ -n "$FIXTURE_PID" ]; then
    kill "$FIXTURE_PID" 2>/dev/null || true
    wait "$FIXTURE_PID" 2>/dev/null || true
  fi
  if [ "$KEEP_DIR" = "1" ]; then
    echo "Demo working directory kept at: $WORK_DIR"
  else
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

cp "$REPO_ROOT/examples/demo/watchman.yaml" "$WORK_DIR/watchman.yaml"
cd "$WORK_DIR"

echo "Workspace: $WORK_DIR"
echo "=== Generate receipt signing key ==="
"$WATCHMAN_BIN" signing keygen --purpose receipt-signing --out receipt

echo "=== Validate configuration ==="
"$WATCHMAN_BIN" check --config watchman.yaml

echo "=== Start local fixture and Watchman ==="
python3 "$REPO_ROOT/examples/local-mcp/server.py" --listen 127.0.0.1:3000 >fixture.log 2>&1 &
FIXTURE_PID=$!
"$WATCHMAN_BIN" run --config watchman.yaml \
  --mcp-listen 127.0.0.1:8889 \
  --mcp-upstream http://127.0.0.1:3000/mcp >watchman.log 2>&1 &
WATCHMAN_PID=$!

ready=0
for _ in $(seq 1 80); do
  if curl -fsS http://127.0.0.1:8888/healthz >/dev/null 2>&1 && \
     curl -fsS http://127.0.0.1:3000/healthz >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$WATCHMAN_PID" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if [ "$ready" != "1" ]; then
  echo "error: services did not become ready" >&2
  echo "--- watchman.log ---" >&2
  cat watchman.log >&2 || true
  echo "--- fixture.log ---" >&2
  cat fixture.log >&2 || true
  exit 1
fi

echo "=== Run demonstration agent ==="
set +e
python3 "$REPO_ROOT/examples/demo/agent.py"
AGENT_RC=$?
set -e

# Stop Watchman and the fixture before offline evidence verification.
kill "$WATCHMAN_PID" "$FIXTURE_PID" 2>/dev/null || true
wait "$WATCHMAN_PID" 2>/dev/null || true
WATCHMAN_PID=""
wait "$FIXTURE_PID" 2>/dev/null || true
FIXTURE_PID=""

echo "=== Policy decisions from Watchman audit log ==="
grep '"method":"tools/call"' watchman.log || true

echo "=== Verify signed evidence ==="
set +e
"$WATCHMAN_BIN" evidence verify ./evidence \
  --pub receipt.pub --require-signature --strict-permissions
VERIFY_RC=$?
set -e

echo "=== Export verified evidence ==="
set +e
"$WATCHMAN_BIN" evidence export ./evidence \
  --pub receipt.pub --output ./evidence-export.json
EXPORT_RC=$?
set -e
if [ -f ./evidence-export.json ]; then
  echo "Export file: $WORK_DIR/evidence-export.json"
fi

if [ "$AGENT_RC" != "0" ] || [ "$VERIFY_RC" != "0" ] || [ "$EXPORT_RC" != "0" ]; then
  echo "RESULT: FAILED (agent=$AGENT_RC verify=$VERIFY_RC export=$EXPORT_RC)" >&2
  exit 1
fi
echo "RESULT: demonstration passed (agent, evidence verification, evidence export)"
