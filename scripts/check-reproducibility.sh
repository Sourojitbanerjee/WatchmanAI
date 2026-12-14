#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Builds the linux/amd64 binary twice in separate clean trees with separate
# build caches and compares the SHA-256 hashes. Reproducible builds must match.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

expected_go="$(grep -oE '^ARG GO_IMAGE=golang:[0-9]+\.[0-9]+\.[0-9]+' Dockerfile | head -n1 | sed 's/.*golang://')"
export GOTOOLCHAIN="go${expected_go}"

version="${VERSION:-9.9.9}"
commit="${RELEASE_COMMIT:-0123456789abcdef0123456789abcdef01234567}"
ldflags="-s -w"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.Version=${version}"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.BuildDate=2026-01-01T00:00:00Z"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.GitCommit=${commit}"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.GoVersion=go${expected_go}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for n in a b; do
	mkdir -p "$work/$n/src"
	rsync -a --exclude .git --exclude .freebuff --exclude dist --exclude '*.log' \
		"$repo_root/" "$work/$n/src/"
	(
		cd "$work/$n/src"
		env GOCACHE="$work/$n/cache" CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS= \
			go build -trimpath -buildvcs=false -ldflags "$ldflags" \
			-o "$work/$n/watchman" ./cmd/watchman
	)
done

hash_a="$(shasum -a 256 "$work/a/watchman" | awk '{print $1}')"
hash_b="$(shasum -a 256 "$work/b/watchman" | awk '{print $1}')"

echo "build A: $hash_a"
echo "build B: $hash_b"
if [[ "$hash_a" != "$hash_b" ]]; then
	echo "reproducibility: FAILED (linux/amd64 hashes differ)" >&2
	exit 1
fi
echo "reproducibility: OK (linux/amd64)"
