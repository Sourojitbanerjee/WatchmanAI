#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Builds the complete release artifact set twice in independent clean source
# trees with separate Go build/module caches and compares every output file:
# archives, per-target SBOMs, release manifest, dependency inventory,
# build-info, and checksums. Reproducible releases must match byte-for-byte for
# the same source, flags, toolchain, version, and commit.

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
version="${version#v}"
commit="${RELEASE_COMMIT:-0123456789abcdef0123456789abcdef01234567}"
epoch="${SOURCE_DATE_EPOCH:-1767225600}"

work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

for n in a b; do
	mkdir -p "$work/$n/src" "$work/$n/dist" "$work/$n/gocache" "$work/$n/gomodcache" "$work/$n/gopath" "$work/$n/home"
	(
		cd "$repo_root"
		tar --exclude='./.git' --exclude='./.freebuff' --exclude='./dist' \
			--exclude='./build' --exclude='*.log' -cf - .
	) | tar -xf - -C "$work/$n/src"
	# cyclonedx-gomod requires git metadata to resolve the main module. Create
	# the same deterministic clean checkout metadata in each independent tree.
	(
		cd "$work/$n/src"
		env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
			GIT_AUTHOR_NAME="Watchman Repro" GIT_AUTHOR_EMAIL="repro@example.invalid" \
			GIT_COMMITTER_NAME="Watchman Repro" GIT_COMMITTER_EMAIL="repro@example.invalid" \
			GIT_AUTHOR_DATE="${epoch} +0000" GIT_COMMITTER_DATE="${epoch} +0000" \
			git -c init.defaultBranch=main init -q
		env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
			GIT_AUTHOR_NAME="Watchman Repro" GIT_AUTHOR_EMAIL="repro@example.invalid" \
			GIT_COMMITTER_NAME="Watchman Repro" GIT_COMMITTER_EMAIL="repro@example.invalid" \
			GIT_AUTHOR_DATE="${epoch} +0000" GIT_COMMITTER_DATE="${epoch} +0000" \
			git add -A
		env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
			GIT_AUTHOR_NAME="Watchman Repro" GIT_AUTHOR_EMAIL="repro@example.invalid" \
			GIT_COMMITTER_NAME="Watchman Repro" GIT_COMMITTER_EMAIL="repro@example.invalid" \
			GIT_AUTHOR_DATE="${epoch} +0000" GIT_COMMITTER_DATE="${epoch} +0000" \
			git commit -q --no-gpg-sign -m "reproducibility source snapshot"
	)
	echo "reproducibility: building complete release set in clean environment $n"
	if ! (
		cd "$work/$n/src"
		env GOCACHE="$work/$n/gocache" \
			GOMODCACHE="$work/$n/gomodcache" \
			GOPATH="$work/$n/gopath" \
			HOME="$work/$n/home" \
			GOFLAGS= \
			VERSION="$version" \
			RELEASE_COMMIT="$commit" \
			SOURCE_DATE_EPOCH="$epoch" \
			ALLOW_DIRTY=1 \
			DIST_DIR="$work/$n/dist" \
			./scripts/release-build.sh
	) >"$work/$n/build.log" 2>&1; then
		echo "reproducibility: build $n failed" >&2
		cat "$work/$n/build.log" >&2
		exit 1
	fi
done

expected_files=(
	"watchman_${version}_linux_amd64.tar.gz"
	"watchman_${version}_linux_arm64.tar.gz"
	"watchman_${version}_windows_amd64.zip"
	"watchman_${version}_darwin_amd64.tar.gz"
	"watchman_${version}_darwin_arm64.tar.gz"
	"watchman_${version}_linux_amd64.cdx.json"
	"watchman_${version}_linux_arm64.cdx.json"
	"watchman_${version}_windows_amd64.cdx.json"
	"watchman_${version}_darwin_amd64.cdx.json"
	"watchman_${version}_darwin_arm64.cdx.json"
	"watchman_${version}_release-manifest.json"
	"watchman_${version}_dependencies.txt"
	"watchman_${version}_build-info.txt"
	"watchman_${version}_checksums.txt"
)

fail=0
for n in a b; do
	for f in "${expected_files[@]}"; do
		if [[ ! -f "$work/$n/dist/$f" || -L "$work/$n/dist/$f" ]]; then
			echo "reproducibility: FAILED (environment $n missing or symlinked $f)" >&2
			fail=1
		fi
	done
done

list_a="$(cd "$work/a/dist" && LC_ALL=C ls -1A | LC_ALL=C sort)"
list_b="$(cd "$work/b/dist" && LC_ALL=C ls -1A | LC_ALL=C sort)"
if [[ "$list_a" != "$list_b" ]]; then
	echo "reproducibility: FAILED (output file sets differ)" >&2
	diff <(printf '%s\n' "$list_a") <(printf '%s\n' "$list_b") >&2 || true
	fail=1
fi

for f in "${expected_files[@]}"; do
	if [[ ! -f "$work/a/dist/$f" || ! -f "$work/b/dist/$f" ]]; then
		continue
	fi
	hash_a="$(hash_file "$work/a/dist/$f")"
	hash_b="$(hash_file "$work/b/dist/$f")"
	echo "$f A: $hash_a"
	echo "$f B: $hash_b"
	if [[ "$hash_a" != "$hash_b" ]]; then
		echo "reproducibility: FAILED ($f hashes differ)" >&2
		fail=1
	else
		echo "reproducibility: OK ($f)"
	fi
done

if ((fail != 0)); then
	exit 1
fi
echo "reproducibility: all complete release artifacts match across independent clean environments"
