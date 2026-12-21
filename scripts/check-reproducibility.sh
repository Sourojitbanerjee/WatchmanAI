#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Builds every supported release target twice in separate clean trees with
# separate build caches and compares the SHA-256 hashes. Reproducible builds
# must match for the same source, flags, toolchain, version, and commit.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

expected_go="$(grep -oE '^ARG GO_IMAGE=golang:[0-9]+\.[0-9]+\.[0-9]+' Dockerfile | head -n1 | sed 's/.*golang://')"
if [[ -z "$expected_go" ]]; then
	echo "reproducibility: cannot read the Go toolchain from Dockerfile" >&2
	exit 2
fi
export GOTOOLCHAIN="go${expected_go}"
if [[ "$(go env GOVERSION)" != "go${expected_go}" ]]; then
	echo "reproducibility: toolchain mismatch (want go${expected_go}, got $(go env GOVERSION))" >&2
	exit 1
fi

hash_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

version="${VERSION:-9.9.9}"
commit="${RELEASE_COMMIT:-0123456789abcdef0123456789abcdef01234567}"
ldflags="-s -w"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.Version=${version}"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.BuildDate=2026-01-01T00:00:00Z"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.GitCommit=${commit}"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.GoVersion=go${expected_go}"

targets=(
	"darwin arm64"
	"darwin amd64"
	"linux amd64"
	"linux arm64"
	"windows amd64"
)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for n in a b; do
	mkdir -p "$work/$n/src" "$work/$n/bin" "$work/$n/cache"
	(
		cd "$repo_root"
		tar --exclude='./.git' --exclude='./.freebuff' --exclude='./dist' \
			--exclude='./build' --exclude='*.log' -cf - .
	) | tar -xf - -C "$work/$n/src"
	for target in "${targets[@]}"; do
		read -r goos goarch <<<"$target"
		suffix=""
		[[ "$goos" == "windows" ]] && suffix=".exe"
		(
			cd "$work/$n/src"
			env GOCACHE="$work/$n/cache" CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOFLAGS= \
				go build -trimpath -buildvcs=false -ldflags "$ldflags" \
				-o "$work/$n/bin/watchman_${goos}_${goarch}${suffix}" ./cmd/watchman
		)
	done
done

fail=0
for target in "${targets[@]}"; do
	read -r goos goarch <<<"$target"
	name="watchman_${goos}_${goarch}"
	[[ "$goos" == "windows" ]] && name+=".exe"
	hash_a="$(hash_file "$work/a/bin/$name")"
	hash_b="$(hash_file "$work/b/bin/$name")"
	echo "${goos}/${goarch} A: $hash_a"
	echo "${goos}/${goarch} B: $hash_b"
	if [[ "$hash_a" != "$hash_b" ]]; then
		echo "reproducibility: FAILED (${goos}/${goarch} hashes differ)" >&2
		fail=1
	else
		echo "reproducibility: OK (${goos}/${goarch})"
	fi
done

if ((fail != 0)); then
	exit 1
fi
