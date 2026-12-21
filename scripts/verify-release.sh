#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Independent verification of a Watchman release directory.
#
#   ./scripts/verify-release.sh --dir dist --version 1.2.3 --repo <owner>/<repo>
#   ./scripts/verify-release.sh --dir dist --version 1.2.3 --repo <owner>/<repo> \
#       --commit <40-hex> --strict
#
# Checksum verification always runs. --strict additionally requires a keyless
# cosign bundle for the checksum file and a GitHub artifact attestation for every
# archive. Strict mode fails closed when the tools or evidence are missing.
#
# Integrity (SHA-256) is not authenticity. Only the signature, attestation, and
# the OIDC identity checks prove who built the artifact.

set -euo pipefail

dir=""
version=""
repo=""
commit=""
strict=0

usage() {
	sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
	exit 2
}

while (($# > 0)); do
	case "$1" in
	--dir) dir="${2:-}"; shift 2 ;;
	--version) version="${2:-}"; shift 2 ;;
	--repo) repo="${2:-}"; shift 2 ;;
	--commit) commit="${2:-}"; shift 2 ;;
	--strict) strict=1; shift ;;
	-h|--help) usage ;;
	*) echo "verify-release: unknown argument $1" >&2; usage ;;
	esac
done

if [[ -z "$dir" || -z "$version" || -z "$repo" ]]; then
	echo "verify-release: --dir, --version, and --repo are required" >&2
	usage
fi

version="${version#v}"
fail=0
note() {
	echo "verify-release: $*" >&2
	fail=1
}

sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

checksums="$dir/watchman_${version}_checksums.txt"
if [[ ! -f "$checksums" ]]; then
	echo "verify-release: missing $checksums" >&2
	exit 1
fi

# 1. Every checksum must match, and every listed file must exist.
while IFS= read -r line; do
	[[ -z "$line" ]] && continue
	hash="${line%% *}"
	file="${line#* }"
	file="${file# }"
	if [[ ! -f "$dir/$file" ]]; then
		note "listed artifact is missing: $file"
		continue
	fi
	actual="$(sha256_file "$dir/$file")"
	if [[ "$actual" != "$hash" ]]; then
		note "checksum mismatch for $file (want $hash, got $actual)"
	fi
done <"$checksums"

# 1b. Build metadata must be present, consistent, and tied to the release.
build_info="$dir/watchman_${version}_build-info.txt"
if [[ ! -f "$build_info" ]]; then
	note "missing build metadata file watchman_${version}_build-info.txt"
else
	for key in version source_revision build_date_utc source_date_epoch go_toolchain build_flags sbom dirty_tree; do
		if ! grep -q "^${key}:" "$build_info"; then
			note "build metadata is missing key: ${key}"
		fi
	done
	bi_version="$(awk -F': ' '/^version:/{print $2; exit}' "$build_info")"
	if [[ "$bi_version" != "$version" ]]; then
		note "build metadata version does not match release version (${bi_version})"
	fi
	bi_commit="$(awk -F': ' '/^source_revision:/{print $2; exit}' "$build_info")"
	if [[ -n "$commit" && "$bi_commit" != "$commit" ]]; then
		note "build metadata source_revision does not match expected commit (${bi_commit})"
	fi
	if ! grep -Eq '^source_revision: [0-9a-f]{40}$' "$build_info"; then
		note "build metadata source_revision is not a full 40-character commit"
	fi
fi

# 1c. Release manifest and dependency inventory must match the actual files.
manifest="$dir/watchman_${version}_release-manifest.json"
dependencies="$dir/watchman_${version}_dependencies.txt"
if [[ ! -f "$dependencies" ]]; then
	note "missing dependency inventory watchman_${version}_dependencies.txt"
elif ! grep -qvE '^[[:space:]]*(#|$)' "$dependencies"; then
	note "dependency inventory is empty"
fi
if [[ ! -f "$manifest" ]]; then
	note "missing release manifest watchman_${version}_release-manifest.json"
else
	if ! python3 - "$manifest" "$dir" "$version" "$commit" <<'PY'
import hashlib, json, os, sys

manifest_path, dist_dir, version, commit = sys.argv[1:5]
with open(manifest_path) as fh:
    manifest = json.load(fh)
if manifest.get("schema_version") != 1:
    sys.exit("unsupported release manifest schema version")
if manifest.get("project") != "WatchmanAI":
    sys.exit("release manifest project mismatch")
if manifest.get("version") != version:
    sys.exit("release manifest version mismatch")
if commit and manifest.get("source_revision") != commit:
    sys.exit("release manifest source revision mismatch")
if not isinstance(manifest.get("dirty_tree"), bool):
    sys.exit("release manifest dirty_tree is not boolean")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

deps_name = manifest.get("dependencies_file")
deps_path = os.path.join(dist_dir, str(deps_name))
if not deps_name or not os.path.isfile(deps_path):
    sys.exit("release manifest dependency inventory is missing")
if sha256(deps_path) != manifest.get("dependencies_sha256"):
    sys.exit("dependency inventory hash mismatch")

build_info = manifest.get("build_info_file")
if not build_info or not os.path.isfile(os.path.join(dist_dir, str(build_info))):
    sys.exit("release manifest build-info file is missing")

artifacts = manifest.get("artifacts")
if not isinstance(artifacts, list) or len(artifacts) != 5:
    sys.exit("release manifest must list five platform artifacts")
seen = set()
expected = {("darwin", "arm64"), ("darwin", "amd64"), ("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64")}
for entry in artifacts:
    key = (entry.get("os"), entry.get("arch"))
    if key in seen:
        sys.exit(f"duplicate artifact entry: {key}")
    seen.add(key)
    archive = entry.get("archive")
    if not archive or not os.path.isfile(os.path.join(dist_dir, str(archive))):
        sys.exit(f"manifest archive is missing: {archive}")
    if sha256(os.path.join(dist_dir, str(archive))) != entry.get("archive_sha256"):
        sys.exit(f"manifest archive hash mismatch: {archive}")
    sbom = entry.get("sbom")
    if not sbom:
        sys.exit(f"manifest SBOM is missing for {key}")
    sbom_path = os.path.join(dist_dir, str(sbom))
    if not os.path.isfile(sbom_path):
        sys.exit(f"manifest SBOM file is missing: {sbom}")
    if sha256(sbom_path) != entry.get("sbom_sha256"):
        sys.exit(f"manifest SBOM hash mismatch: {sbom}")
if seen != expected:
    sys.exit("release manifest artifact target set mismatch")
PY
	then
		note "release manifest validation failed"
	fi
fi

# 2. Every supported platform archive and SBOM must be present.
for target in linux_amd64 linux_arm64 windows_amd64 darwin_amd64 darwin_arm64; do
	if [[ "$target" == windows_* ]]; then
		archive="watchman_${version}_${target}.zip"
	else
		archive="watchman_${version}_${target}.tar.gz"
	fi
	if [[ ! -f "$dir/$archive" ]]; then
		note "missing platform archive $archive"
	fi
	if [[ ! -f "$dir/watchman_${version}_${target}.cdx.json" ]]; then
		note "missing SBOM watchman_${version}_${target}.cdx.json"
	fi
done

# 3. SBOM structure and identity.
for sbom in "$dir"/watchman_"${version}"_*.cdx.json; do
	[[ -e "$sbom" ]] || continue
	if ! python3 - "$sbom" "$version" "$commit" <<'PY'
import json, sys

path, version, commit = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path) as fh:
    doc = json.load(fh)
if doc.get("bomFormat") != "CycloneDX":
    sys.exit("not a CycloneDX document")
raw_spec = str(doc.get("specVersion", ""))
parts = raw_spec.split(".")
if len(parts) < 2 or not all(p.isdigit() for p in parts[:2]) or (int(parts[0]), int(parts[1])) < (1, 5):
    sys.exit("unsupported CycloneDX spec version")
component = doc.get("metadata", {}).get("component", {})
if component.get("version") != version:
    sys.exit(f"SBOM version {component.get('version')!r} does not match {version!r}")
props = {p.get("name"): p.get("value") for p in component.get("properties", [])}
if commit and props.get("watchman:source_revision") != commit:
    sys.exit("SBOM source revision does not match the expected commit")
if not doc.get("components"):
    sys.exit("SBOM has no dependency components")
PY
	then
		note "SBOM validation failed: $(basename "$sbom")"
	fi
done

# 4. Strict: signature and attestation evidence.
if ((strict == 1)); then
	if ! command -v cosign >/dev/null 2>&1; then
		note "strict mode requires cosign on PATH"
	else
		bundle="${checksums}.bundle"
		if [[ ! -f "$bundle" ]]; then
			note "strict mode requires $bundle"
		elif ! cosign verify-blob \
			--bundle "$bundle" \
			--certificate-identity-regexp "^https://github.com/${repo}/\.github/workflows/release\.yml@refs/(tags|heads)/.*$" \
			--certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
			"$checksums" >/dev/null 2>&1; then
			note "cosign signature verification failed for the checksum file"
		fi
	fi

	if ! command -v gh >/dev/null 2>&1; then
		note "strict mode requires the GitHub CLI (gh) for attestation verification"
	else
		for artifact in "$dir"/watchman_"${version}"_*.tar.gz "$dir"/watchman_"${version}"_*.zip "$dir"/watchman_"${version}"_*.cdx.json; do
			[[ -e "$artifact" ]] || continue
			if ! gh attestation verify "$artifact" --repo "$repo" >/dev/null 2>&1; then
				note "attestation verification failed: $(basename "$artifact")"
			fi
		done
	fi
fi

if ((fail != 0)); then
	echo "verify-release: FAILED" >&2
	exit 1
fi
if ((strict == 1)); then
	echo "verify-release: OK (checksums, manifest, dependencies, SBOM, signature, attestations)"
else
	echo "verify-release: OK (checksums, manifest, dependencies, SBOM; authenticity not checked without --strict)"
fi
