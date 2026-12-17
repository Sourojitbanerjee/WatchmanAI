#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-source-headers.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Third-party dependencies under node_modules and vendor are excluded.
mkdir -p "$tmp/examples/browserless/node_modules/pkg" "$tmp/vendor/dep"
printf '#!/bin/sh\necho third-party\n' > "$tmp/examples/browserless/node_modules/pkg/install.sh"
printf 'package dep\n' > "$tmp/vendor/dep/dep.go"
WATCHMAN_REPO_ROOT="$tmp" "$script" >/dev/null

# A new Watchman-owned Go file without a header must fail.
mkdir -p "$tmp/internal/newpkg"
printf 'package newpkg\n' > "$tmp/internal/newpkg/new.go"
if WATCHMAN_REPO_ROOT="$tmp" "$script" >/dev/null 2>&1; then
	echo "test-source-headers: new Watchman Go file was not checked" >&2
	exit 1
fi
printf '// Copyright 2026 Sourojit Banerjee\n// SPDX-License-Identifier: Apache-2.0\n\npackage newpkg\n' > "$tmp/internal/newpkg/new.go"
WATCHMAN_REPO_ROOT="$tmp" "$script" >/dev/null

# Deeply nested Watchman shell files remain covered.
mkdir -p "$tmp/internal/a/b/c/d/e/f"
printf '#!/usr/bin/env bash\necho missing header\n' > "$tmp/internal/a/b/c/d/e/f/tool.sh"
if WATCHMAN_REPO_ROOT="$tmp" "$script" >/dev/null 2>&1; then
	echo "test-source-headers: deeply nested Watchman shell file was not checked" >&2
	exit 1
fi
printf '#!/usr/bin/env bash\n# Copyright 2026 Sourojit Banerjee\n# SPDX-License-Identifier: Apache-2.0\n' > "$tmp/internal/a/b/c/d/e/f/tool.sh"
WATCHMAN_REPO_ROOT="$tmp" "$script" >/dev/null

echo "test-source-headers: OK"
