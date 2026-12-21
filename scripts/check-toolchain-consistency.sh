#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Verifies that the Go module language version, the Docker builder image, and
# every CI workflow agree on the supported Go release line.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail=0
note() {
	echo "toolchain-consistency: $*" >&2
	fail=1
}

mod_version="$(awk '/^go /{print $2; exit}' go.mod)"
if [[ -z "$mod_version" ]]; then
	note "go.mod has no go directive"
fi
mod_series="${mod_version%.*}"
if [[ "$mod_version" != *.*.* ]]; then
	# "go 1.26" is a language version; compare on major.minor only.
	mod_series="$mod_version"
else
	mod_series="${mod_version%.*}"
fi

docker_version="$(grep -oE '^ARG GO_IMAGE=golang:[0-9]+\.[0-9]+\.[0-9]+' Dockerfile | head -n1 | sed 's/.*golang://')"
if [[ -z "$docker_version" ]]; then
	note "cannot read the pinned Go builder version from Dockerfile"
fi
docker_series="${docker_version%.*}"

mod_toolchain="$(awk '/^toolchain /{print $2; exit}' go.mod)"
if [[ -z "$mod_toolchain" ]]; then
	note "go.mod has no toolchain directive"
elif [[ -n "$docker_version" && "$mod_toolchain" != "go${docker_version}" ]]; then
	note "go.mod toolchain ($mod_toolchain) does not match Dockerfile builder (go${docker_version})"
fi

make_toolchain="$(grep -oE '^GO_TOOLCHAIN[^=]*= *go[0-9]+\.[0-9]+\.[0-9]+' Makefile | head -n1 | grep -oE 'go[0-9]+\.[0-9]+\.[0-9]+')"
if [[ -z "$make_toolchain" ]]; then
	note "Makefile does not pin GO_TOOLCHAIN"
elif [[ -n "$docker_version" && "$make_toolchain" != "go${docker_version}" ]]; then
	note "Makefile GO_TOOLCHAIN ($make_toolchain) does not match Dockerfile builder (go${docker_version})"
fi

if [[ -n "$mod_version" && -n "$docker_version" && "$mod_series" != "$docker_series" ]]; then
	note "go.mod ($mod_version) and Dockerfile builder ($docker_version) disagree on the Go minor version"
fi
if [[ -n "$mod_version" && -n "$docker_version" ]]; then
	# The builder must not be older than the language version it compiles.
	if [[ "$(printf '%s\n%s\n' "$mod_version" "$docker_version" | sort -V | head -n1)" == "$docker_version" && "$mod_version" != "$docker_version" ]]; then
		note "Dockerfile builder ($docker_version) is older than go.mod ($mod_version)"
	fi
fi

while IFS= read -r line; do
	file="${line%%:*}"
	version="$(printf '%s' "$line" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
	if [[ -n "$docker_version" && "$version" != "$docker_version" ]]; then
		note "$file pins Go $version but Dockerfile pins $docker_version"
	fi
done < <(grep -rn 'GO_VERSION:' .github/workflows --include='*.yml' 2>/dev/null || true)

if ((fail != 0)); then
	echo "toolchain-consistency: FAILED" >&2
	exit 1
fi

echo "toolchain-consistency: OK (go.mod=$mod_version toolchain=$mod_toolchain Makefile=$make_toolchain Dockerfile=$docker_version)"
