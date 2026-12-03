#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

forbidden_spdx='SPDX-License-Identifier: Elastic-''2.0'
forbidden_notice='Licensed under the Elastic License ''2.0'

missing=0
while IFS= read -r -d '' path; do
	header="$(head -n 10 "$path")"
	if ! printf '%s\n' "$header" | grep -q 'Copyright'; then
		echo "$path: missing copyright statement" >&2
		missing=1
	fi
	if printf '%s\n' "$header" | grep -qE "$forbidden_spdx|$forbidden_notice"; then
		echo "$path: forbidden non-Apache license notice in Watchman codebase" >&2
		missing=1
	fi
	if ! printf '%s\n' "$header" | grep -q 'SPDX-License-Identifier: Apache-2.0'; then
		echo "$path: missing SPDX-License-Identifier: Apache-2.0" >&2
		missing=1
	fi
done < <(
	find . -maxdepth 6 \
		\( -path './.git' -o -path './.git/*' \) -prune -o \
		-type f \( -name '*.go' -o -name '*.sh' \) -print0
)

if ((missing != 0)); then
	echo "source-headers: FAILED" >&2
	exit 1
fi

echo "source-headers: OK"
