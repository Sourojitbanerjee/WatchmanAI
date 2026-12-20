#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Phase 8.11 configuration drift and enforcement baseline check.
# Detects unauthorized weakening of production configs, presets, or egress registry invariants.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail=0
note() {
	echo "security-drift: $*" >&2
	fail=1
}

require() {
	local pattern="$1" file="$2" label="$3"
	if ! grep -Eq "$pattern" "$file"; then
		note "$label missing in $file"
	fi
}

# 1. Production deployment configs must keep enforce: true and fail_policy: fail_closed.
require '^enforce: true$' deploy/docker/watchman.yaml.example "enforce: true"
require 'fail_policy: fail_closed' deploy/docker/watchman.yaml.example "fail_policy: fail_closed"
require '^    enforce: true$' deploy/kubernetes/configmap.yaml "enforce: true"
require 'fail_policy: fail_closed' deploy/kubernetes/configmap.yaml "fail_policy: fail_closed"

# 2. Validate built-in enforcement presets.
for preset in configs/strict.yaml configs/balanced.yaml configs/hostile-model.yaml; do
	if ! go run ./cmd/watchman check -c "$preset" >/dev/null 2>&1; then
		note "preset $preset failed watchman check"
	fi
	require '^enforce: true$' "$preset" "enforce: true"
done

# 3. Verify egress registry & untracked call-site invariants have not drifted.
if ! go test -count=1 ./internal/egress/... >/dev/null 2>&1; then
	note "internal/egress registry/call-site invariant tests failed"
fi

if ((fail != 0)); then
	echo "security-drift: FAILED" >&2
	exit 1
fi

echo "security-drift: OK"
