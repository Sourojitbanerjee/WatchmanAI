#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Deterministic release build for Watchman.
#
# Outputs, in $DIST_DIR (default: dist):
#   watchman_<VERSION>_<os>_<arch>[.exe]
#   watchman_<VERSION>_<os>_<arch>.tar.gz | .zip   (binary + LICENSE + NOTICE)
#   watchman_<VERSION>_<os>_<arch>.cdx.json        (CycloneDX SBOM)
#   watchman_<VERSION>_checksums.txt                (SHA-256, sorted)
#   watchman_<VERSION>_build-info.txt
#
# Required: VERSION (for example 1.2.3). Optional: RELEASE_COMMIT,
# SOURCE_DATE_EPOCH, DIST_DIR, SBOM=0 to skip SBOM generation,
# ALLOW_DIRTY=1 to build an uncommitted tree (not for a real release).

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

require_cmd() {
	if ! command -v "$1" >/dev/null 2>&1; then
		echo "release-build: required command '$1' not found" >&2
		exit 2
	fi
}
require_cmd python3
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
	echo "release-build: required command 'sha256sum' or 'shasum' not found" >&2
	exit 2
fi

VERSION="${VERSION:-}"
if [[ -z "$VERSION" ]]; then
	echo "release-build: VERSION is required (for example VERSION=1.2.3)" >&2
	exit 2
fi
VERSION="${VERSION#v}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
	echo "release-build: VERSION '$VERSION' is not a semver release version" >&2
	exit 2
fi

DIST_DIR="${DIST_DIR:-dist}"
SBOM="${SBOM:-1}"
ALLOW_DIRTY="${ALLOW_DIRTY:-0}"

if [[ -n "$(git status --porcelain 2>/dev/null || true)" ]]; then
	if [[ "$ALLOW_DIRTY" != "1" ]]; then
		echo "release-build: working tree is dirty; commit the release source or set ALLOW_DIRTY=1 for a test build" >&2
		exit 1
	fi
fi

COMMIT="${RELEASE_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
if [[ ! "$COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
	echo "release-build: RELEASE_COMMIT '$COMMIT' must be a full 40-character lowercase git commit" >&2
	exit 2
fi

expected_go="$(grep -oE '^ARG GO_IMAGE=golang:[0-9]+\.[0-9]+\.[0-9]+' Dockerfile | head -n1 | sed 's/.*golang://')"
if [[ -z "$expected_go" ]]; then
	echo "release-build: cannot read the Go toolchain from Dockerfile" >&2
	exit 2
fi
export GOTOOLCHAIN="go${expected_go}"
if [[ "$(go env GOVERSION)" != "go${expected_go}" ]]; then
	echo "release-build: toolchain mismatch (want go${expected_go}, got $(go env GOVERSION))" >&2
	exit 1
fi

if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
	epoch="$SOURCE_DATE_EPOCH"
elif git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	epoch="$(git show -s --format=%ct HEAD)"
else
	epoch=0
fi
if ! [[ "$epoch" =~ ^[0-9]+$ ]]; then
	echo "release-build: SOURCE_DATE_EPOCH must be an integer" >&2
	exit 2
fi
if build_date="$(date -u -d "@${epoch}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)"; then
	:
else
	build_date="$(date -u -r "${epoch}" '+%Y-%m-%dT%H:%M:%SZ')"
fi

mkdir -p "$DIST_DIR"
if [[ -n "$(find "$DIST_DIR" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
	echo "release-build: $DIST_DIR is not empty; use a fresh directory" >&2
	exit 1
fi

ldflags="-s -w"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.Version=${VERSION}"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.BuildDate=${build_date}"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.GitCommit=${COMMIT}"
ldflags+=" -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.GoVersion=go${expected_go}"

targets=(
	"linux amd64"
	"linux arm64"
	"windows amd64"
	"darwin amd64"
	"darwin arm64"
)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sbom_tool=""
if [[ "$SBOM" == "1" ]]; then
	# -trimpath removes machine-specific build paths from the tool and from the
	# tool binary hash embedded in metadata.tools of every generated SBOM.
	# Without it, independent clean environments produce different SBOM hashes.
	GOBIN="$work/bin" go install -trimpath github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
	sbom_tool="$work/bin/cyclonedx-gomod"
fi

for target in "${targets[@]}"; do
	read -r goos goarch <<<"$target"
	name="watchman_${VERSION}_${goos}_${goarch}"
	bin="watchman"
	[[ "$goos" == "windows" ]] && bin="watchman.exe"

	echo "release-build: compiling ${goos}/${goarch}"
	env CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOFLAGS= \
		go build -trimpath -buildvcs=false -ldflags "$ldflags" \
		-o "$DIST_DIR/$name/$bin" ./cmd/watchman

	cp LICENSE NOTICE "$DIST_DIR/$name/"
	if [[ "$goos" == "windows" ]]; then
		archive="$name.zip"
	else
		archive="$name.tar.gz"
	fi
	python3 - "$DIST_DIR/$name" "$DIST_DIR/$archive" "$epoch" "$goos" <<'PY'
import os, sys, tarfile, zipfile, gzip, io

staging, archive, epoch, goos = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
files = []
for root, _dirs, names in os.walk(staging):
    for n in sorted(names):
        full = os.path.join(root, n)
        files.append((os.path.relpath(full, staging), full))
files.sort()

if goos == "windows":
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for rel, full in files:
            info = zipfile.ZipInfo(rel.replace(os.sep, "/"), date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            executable = rel == "watchman" or rel.endswith(".exe")
            info.external_attr = ((0o755 if executable else 0o644) | 0o100000) << 16
            with open(full, "rb") as fh:
                z.writestr(info, fh.read())
else:
    with open(archive, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
                for rel, full in files:
                    ti = tarfile.TarInfo(rel.replace(os.sep, "/"))
                    ti.size = os.path.getsize(full)
                    ti.mtime = epoch
                    ti.mode = 0o755 if (rel == "watchman" or rel.endswith(".exe")) else 0o644
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = ""
                    with open(full, "rb") as fh:
                        tar.addfile(ti, fh)
PY

	if [[ -n "$sbom_tool" ]]; then
		sbom="$DIST_DIR/${name}.cdx.json"
		env GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 GOFLAGS= \
			"$sbom_tool" app -json -output "$sbom" -licenses -main cmd/watchman \
			-notimestamp -noserial . >/dev/null
		python3 - "$sbom" "$VERSION" "$COMMIT" "$goos" "$goarch" <<'PY'
import json, sys
path, version, commit, goos, goarch = sys.argv[1:6]
with open(path) as fh:
    doc = json.load(fh)
component = doc.setdefault("metadata", {}).setdefault("component", {})
component["version"] = version
props = component.setdefault("properties", [])
props[:] = [p for p in props if p.get("name") not in (
    "watchman:source_revision", "watchman:build_version")]
props.append({"name": "watchman:source_revision", "value": commit})
props.append({"name": "watchman:build_version", "value": version})
with open(path, "w") as fh:
    json.dump(doc, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
	fi

	rm -rf "$DIST_DIR/$name"
done

dependencies="watchman_${VERSION}_dependencies.txt"
{
	echo "# Watchman dependency inventory"
	echo "version: ${VERSION}"
	echo "source_revision: ${COMMIT}"
	echo "go_toolchain: go${expected_go}"
	echo "format: module_path version replacement module_sum"
	echo
	LC_ALL=C go list -m -f '{{if not .Main}}{{.Path}} {{.Version}} {{if .Replace}}{{.Replace.Path}}@{{.Replace.Version}}{{else}}-{{end}} {{.Sum}}{{end}}' all \
		| sed '/^[[:space:]]*$/d' | LC_ALL=C sort
} >"$DIST_DIR/$dependencies"

dirty_state="$([[ -n "$(git status --porcelain 2>/dev/null || true)" ]] && echo true || echo false)"
{
	echo "version: ${VERSION}"
	echo "source_revision: ${COMMIT}"
	echo "build_date_utc: ${build_date}"
	echo "source_date_epoch: ${epoch}"
	echo "go_toolchain: go${expected_go}"
	echo "build_flags: -trimpath -buildvcs=false -ldflags=\"${ldflags}\""
	echo "sbom: $([[ "$SBOM" == "1" ]] && echo 'cyclonedx-1.6-json' || echo 'omitted')"
	echo "dirty_tree: ${dirty_state}"
} >"$DIST_DIR/watchman_${VERSION}_build-info.txt"

python3 - "$DIST_DIR" "$VERSION" "$COMMIT" "$build_date" "$epoch" "go${expected_go}" "$SBOM" "$dirty_state" <<'PY'
import hashlib, json, os, sys

(dist_dir, version, commit, build_date, epoch, toolchain, sbom_enabled, dirty) = sys.argv[1:9]

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

targets = [
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("windows", "amd64"),
]
artifacts = []
for goos, goarch in targets:
    base = f"watchman_{version}_{goos}_{goarch}"
    archive = base + (".zip" if goos == "windows" else ".tar.gz")
    sbom_name = base + ".cdx.json"
    entry = {
        "os": goos,
        "arch": goarch,
        "archive": archive,
        "archive_sha256": sha256(os.path.join(dist_dir, archive)),
        "sbom": sbom_name if sbom_enabled == "1" else None,
    }
    if sbom_enabled == "1":
        entry["sbom_sha256"] = sha256(os.path.join(dist_dir, sbom_name))
    artifacts.append(entry)

deps_file = f"watchman_{version}_dependencies.txt"
manifest = {
    "schema_version": 1,
    "project": "WatchmanAI",
    "version": version,
    "source_revision": commit,
    "build_date_utc": build_date,
    "source_date_epoch": int(epoch),
    "go_toolchain": toolchain,
    "dirty_tree": dirty == "true",
    "build_info_file": f"watchman_{version}_build-info.txt",
    "dependencies_file": deps_file,
    "dependencies_sha256": sha256(os.path.join(dist_dir, deps_file)),
    "checksums_file": f"watchman_{version}_checksums.txt",
    "artifacts": artifacts,
}
path = os.path.join(dist_dir, f"watchman_{version}_release-manifest.json")
with open(path, "w") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY

(
	cd "$DIST_DIR"
	shopt -s nullglob
	files=(watchman_*)
	# Remove any pre-existing checksum file from the sorted input.
	for f in "${files[@]}"; do
		[[ "$f" == *"_checksums.txt" ]] && continue
		printf '%s' "$f"
		printf '\0'
	done | sort -z | while IFS= read -r -d '' f; do
		if command -v sha256sum >/dev/null 2>&1; then
			sha256sum "$f"
		else
			shasum -a 256 "$f"
		fi
	done >"watchman_${VERSION}_checksums.txt"
)

echo "release-build: wrote artifacts to $DIST_DIR"
ls -1 "$DIST_DIR"
