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
# archive and SBOM. Strict mode fails closed when the tools or evidence are
# missing and binds signatures/attestations to the exact release tag, workflow,
# issuer, and source commit.
#
# Integrity (SHA-256) is not authenticity. Only the signature, attestation, and
# the OIDC identity checks prove who built the artifact.

set -euo pipefail

dir=""
version=""
repo=""
commit=""
tag=""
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
	--tag) tag="${2:-}"; shift 2 ;;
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
tag="${tag:-v${version}}"
fail=0
note() {
	echo "verify-release: $*" >&2
	fail=1
}

if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
	note "version '$version' is not a semver release version"
fi
if [[ "$tag" != "v${version}" ]]; then
	note "tag '$tag' must bind exactly to release version tag 'v${version}'"
fi
if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
	note "repository '$repo' must be in owner/repo form"
fi
if [[ -n "$commit" && ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
	note "commit '$commit' must be a full 40-character lowercase commit"
fi
if ((strict == 1)) && [[ -z "$commit" ]]; then
	note "strict mode requires --commit to bind the release source revision"
fi

# 1. Validate the local release directory completely. Unexpected files,
# duplicate/missing checksums, dirty builds, metadata mismatches, and unsafe
# symlinks all fail closed.
if ! python3 - "$dir" "$version" "$commit" <<'PY'
import hashlib
import json
import os
import re
import sys

dist_dir, version, expected_commit = sys.argv[1:4]
errors = []


def err(message):
    errors.append(message)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def require_regular_file(path, label):
    if not os.path.lexists(path):
        err(f"missing required file: {label}")
        return False
    if os.path.islink(path):
        err(f"symlink is not allowed: {label}")
        return False
    if not os.path.isfile(path):
        err(f"not a regular file: {label}")
        return False
    return True


def load_json_strict(path, label):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as exc:
        err(f"cannot read {label}: {exc}")
        return None
    try:
        return json.loads(raw, object_pairs_hook=no_duplicate_keys)
    except (ValueError, json.JSONDecodeError) as exc:
        err(f"invalid JSON in {label}: {exc}")
        return None


def no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def read_text(path, label):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        err(f"cannot read {label}: {exc}")
        return None


checksums_name = f"watchman_{version}_checksums.txt"
build_info_name = f"watchman_{version}_build-info.txt"
deps_name = f"watchman_{version}_dependencies.txt"
manifest_name = f"watchman_{version}_release-manifest.json"

targets = [
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("windows", "amd64"),
]
archives = {
    f"watchman_{version}_{goos}_{goarch}" + (".zip" if goos == "windows" else ".tar.gz")
    for goos, goarch in targets
}
sboms = {f"watchman_{version}_{goos}_{goarch}.cdx.json" for goos, goarch in targets}
expected_checksummed = archives | sboms | {build_info_name, deps_name, manifest_name}
allowed_top_level = expected_checksummed | {checksums_name, checksums_name + ".bundle"}

if not os.path.isdir(dist_dir):
    err(f"release directory does not exist: {dist_dir}")
else:
    for entry in sorted(os.listdir(dist_dir)):
        if entry not in allowed_top_level:
            err(f"unexpected release artifact: {entry}")

checksums_path = os.path.join(dist_dir, checksums_name)
if require_regular_file(checksums_path, checksums_name):
    checksum_raw = read_text(checksums_path, checksums_name)
    checksum_map = {}
    if checksum_raw is not None:
        lines = checksum_raw.splitlines()
        if not lines:
            err("checksum file is empty")
        for lineno, line in enumerate(lines, 1):
            match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            if not match:
                err(f"malformed checksum line {lineno}: {line!r}")
                continue
            digest, name = match.groups()
            if name in checksum_map:
                err(f"duplicate checksum entry: {name}")
                continue
            if name not in expected_checksummed:
                err(f"unexpected checksum entry: {name}")
            checksum_map[name] = digest
        for name in sorted(expected_checksummed - set(checksum_map)):
            err(f"missing checksum entry: {name}")
        for name in sorted(checksum_map):
            path = os.path.join(dist_dir, name)
            if not require_regular_file(path, name):
                continue
            actual = sha256(path)
            if actual != checksum_map[name]:
                err(f"checksum mismatch for {name} (want {checksum_map[name]}, got {actual})")

# Build-info must be exact-key metadata with a clean tree and a full commit.
build_info_path = os.path.join(dist_dir, build_info_name)
bi = {}
if require_regular_file(build_info_path, build_info_name):
    raw = read_text(build_info_path, build_info_name)
    if raw is not None:
        for lineno, line in enumerate(raw.splitlines(), 1):
            if ":" not in line:
                err(f"malformed build metadata line {lineno}")
                continue
            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()
            if not key:
                err(f"empty build metadata key at line {lineno}")
                continue
            if key in bi:
                err(f"duplicate build metadata key: {key}")
                continue
            bi[key] = value
    for key in (
        "version",
        "source_revision",
        "build_date_utc",
        "source_date_epoch",
        "go_toolchain",
        "build_flags",
        "sbom",
        "dirty_tree",
    ):
        if key not in bi:
            err(f"build metadata is missing key: {key}")
    if bi.get("version") and bi.get("version") != version:
        err(f"build metadata version does not match release version (got {bi.get('version')!r})")
    source_revision = bi.get("source_revision", "")
    if source_revision and not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        err("build metadata source_revision is not a full 40-character lowercase commit")
    if expected_commit and source_revision and source_revision != expected_commit:
        err(f"build metadata source_revision does not match expected commit ({source_revision})")
    if bi.get("dirty_tree") != "false":
        err(f"release build dirty_tree must be false, got {bi.get('dirty_tree')!r}")
    if bi.get("sbom") != "cyclonedx-1.6-json":
        err(f"release build must include CycloneDX SBOMs, got sbom={bi.get('sbom')!r}")
    if not re.fullmatch(r"[0-9]+", bi.get("source_date_epoch", "")):
        err("build metadata source_date_epoch is not an integer")
    if not re.fullmatch(r"go[0-9]+\.[0-9]+\.[0-9]+", bi.get("go_toolchain", "")):
        err("build metadata go_toolchain is invalid")

commit = expected_commit or bi.get("source_revision", "")
if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
    err("no valid 40-character source commit is available")
if not commit:
    err("source commit is required (use --commit or valid build metadata)")

# Dependency inventory header must bind the same version/revision/toolchain.
deps_path = os.path.join(dist_dir, deps_name)
if require_regular_file(deps_path, deps_name):
    deps_raw = read_text(deps_path, deps_name)
    if deps_raw is not None:
        dep_headers = {}
        has_mapping = False
        for line in deps_raw.splitlines():
            if not line.strip():
                continue
            if line.startswith("#"):
                continue
            if ": " in line and line.split(": ", 1)[0] in ("version", "source_revision", "go_toolchain", "format"):
                key, value = line.split(": ", 1)
                dep_headers[key] = value
                continue
            has_mapping = True
        if not has_mapping:
            err("dependency inventory is empty")
        if dep_headers.get("version") != version:
            err("dependency inventory version mismatch")
        if dep_headers.get("source_revision") != commit:
            err("dependency inventory source_revision mismatch")
        if bi and dep_headers.get("go_toolchain") != bi.get("go_toolchain"):
            err("dependency inventory go_toolchain mismatch")

# Release manifest must bind all fields and every actual artifact hash.
manifest_path = os.path.join(dist_dir, manifest_name)
manifest = None
if require_regular_file(manifest_path, manifest_name):
    manifest = load_json_strict(manifest_path, manifest_name)
if isinstance(manifest, dict):
    if manifest.get("schema_version") != 1:
        err("unsupported release manifest schema version")
    if manifest.get("project") != "WatchmanAI":
        err("release manifest project mismatch")
    if manifest.get("version") != version:
        err("release manifest version mismatch")
    if manifest.get("source_revision") != commit:
        err("release manifest source_revision mismatch")
    if manifest.get("dirty_tree") is not False:
        err(f"release manifest dirty_tree must be false, got {manifest.get('dirty_tree')!r}")
    if manifest.get("build_info_file") != build_info_name:
        err("release manifest build_info_file mismatch")
    if manifest.get("dependencies_file") != deps_name:
        err("release manifest dependencies_file mismatch")
    if manifest.get("checksums_file") != checksums_name:
        err("release manifest checksums_file mismatch")
    if manifest.get("go_toolchain") != bi.get("go_toolchain"):
        err("release manifest go_toolchain mismatch")
    if manifest.get("build_date_utc") != bi.get("build_date_utc"):
        err("release manifest build_date_utc mismatch")
    if str(manifest.get("source_date_epoch")) != bi.get("source_date_epoch"):
        err("release manifest source_date_epoch mismatch")
    if require_regular_file(deps_path, deps_name):
        if manifest.get("dependencies_sha256") != sha256(deps_path):
            err("release manifest dependency inventory hash mismatch")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) != 5:
        err("release manifest must list five platform artifacts")
    else:
        seen_targets = set()
        seen_archives = set()
        seen_sboms = set()
        for entry in artifacts:
            if not isinstance(entry, dict):
                err("release manifest contains a non-object artifact entry")
                continue
            key = (entry.get("os"), entry.get("arch"))
            if key in seen_targets:
                err(f"duplicate manifest artifact target: {key}")
            seen_targets.add(key)
            expected_suffix = ".zip" if key[0] == "windows" else ".tar.gz"
            expected_base = f"watchman_{version}_{key[0]}_{key[1]}"
            expected_archive = expected_base + expected_suffix
            expected_sbom = expected_base + ".cdx.json"
            archive = entry.get("archive")
            sbom = entry.get("sbom")
            if archive != expected_archive:
                err(f"manifest archive name mismatch for {key}: {archive!r}")
            if sbom != expected_sbom:
                err(f"manifest SBOM name mismatch for {key}: {sbom!r}")
            if isinstance(archive, str):
                seen_archives.add(archive)
                apath = os.path.join(dist_dir, archive)
                if require_regular_file(apath, archive):
                    if not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("archive_sha256", ""))):
                        err(f"manifest archive_sha256 invalid for {archive}")
                    elif sha256(apath) != entry.get("archive_sha256"):
                        err(f"manifest archive hash mismatch: {archive}")
            if isinstance(sbom, str):
                seen_sboms.add(sbom)
                spath = os.path.join(dist_dir, sbom)
                if require_regular_file(spath, sbom):
                    if not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sbom_sha256", ""))):
                        err(f"manifest sbom_sha256 invalid for {sbom}")
                    elif sha256(spath) != entry.get("sbom_sha256"):
                        err(f"manifest SBOM hash mismatch: {sbom}")
        if seen_targets != set(targets):
            err("release manifest artifact target set mismatch")
        if seen_archives != archives:
            err("release manifest archive set mismatch")
        if seen_sboms != sboms:
            err("release manifest SBOM set mismatch")
else:
    if manifest is not None:
        err("release manifest root must be a JSON object")

# SBOM structure and identity bound to the expected revision.
for sbom_name in sorted(sboms):
    spath = os.path.join(dist_dir, sbom_name)
    if not require_regular_file(spath, sbom_name):
        continue
    doc = load_json_strict(spath, sbom_name)
    if not isinstance(doc, dict):
        continue
    if doc.get("bomFormat") != "CycloneDX":
        err(f"SBOM is not a CycloneDX document: {sbom_name}")
    raw_spec = str(doc.get("specVersion", ""))
    parts = raw_spec.split(".")
    if len(parts) < 2 or not all(p.isdigit() for p in parts[:2]) or (int(parts[0]), int(parts[1])) < (1, 5):
        err(f"SBOM has unsupported CycloneDX spec version: {sbom_name}")
    metadata = doc.get("metadata")
    component = metadata.get("component", {}) if isinstance(metadata, dict) else {}
    if not isinstance(component, dict) or component.get("version") != version:
        err(f"SBOM version mismatch: {sbom_name}")
    props = component.get("properties", []) if isinstance(component, dict) else []
    prop_map = {}
    if isinstance(props, list):
        for prop in props:
            if isinstance(prop, dict) and isinstance(prop.get("name"), str):
                prop_map[prop["name"]] = prop.get("value")
    if prop_map.get("watchman:source_revision") != commit:
        err(f"SBOM source revision does not match expected commit: {sbom_name}")
    if prop_map.get("watchman:build_version") != version:
        err(f"SBOM build version mismatch: {sbom_name}")
    components = doc.get("components")
    if not isinstance(components, list) or not components:
        err(f"SBOM has no dependency components: {sbom_name}")

if errors:
    for message in errors:
        print(f"verify-release: {message}", file=sys.stderr)
    sys.exit(1)
PY
then
	fail=1
fi

# 2. Strict mode: exact signer identity, issuer, workflow, tag, and revision.
if ((strict == 1)); then
	checksums="$dir/watchman_${version}_checksums.txt"
	bundle="${checksums}.bundle"
	expected_identity="https://github.com/${repo}/.github/workflows/release.yml@refs/tags/${tag}"
	expected_issuer="https://token.actions.githubusercontent.com"
	expected_signer_workflow="${repo}/.github/workflows/release.yml"
	expected_source_ref="refs/tags/${tag}"

	if ! command -v cosign >/dev/null 2>&1; then
		note "strict mode requires cosign on PATH"
	elif [[ -L "$bundle" || ! -f "$bundle" ]]; then
		note "strict mode requires a regular non-symlink bundle file $bundle"
	elif ! cosign verify-blob \
		--bundle "$bundle" \
		--certificate-identity "$expected_identity" \
		--certificate-oidc-issuer "$expected_issuer" \
		"$checksums" >/dev/null 2>&1; then
		note "cosign signature verification failed for the checksum file"
	fi

	if ! command -v gh >/dev/null 2>&1; then
		note "strict mode requires the GitHub CLI (gh) for attestation verification"
	elif [[ -z "$commit" ]]; then
		note "strict attestation verification requires a valid source commit"
	else
		strict_artifacts=()
		for target in linux_amd64 linux_arm64 windows_amd64 darwin_amd64 darwin_arm64; do
			if [[ "$target" == windows_* ]]; then
				strict_artifacts+=("$dir/watchman_${version}_${target}.zip")
			else
				strict_artifacts+=("$dir/watchman_${version}_${target}.tar.gz")
			fi
			strict_artifacts+=("$dir/watchman_${version}_${target}.cdx.json")
		done
		for artifact in "${strict_artifacts[@]}"; do
			if [[ -L "$artifact" || ! -f "$artifact" ]]; then
				note "strict mode cannot attest missing or symlinked artifact: $(basename "$artifact")"
				continue
			fi
			if ! gh attestation verify "$artifact" \
				--repo "$repo" \
				--signer-workflow "$expected_signer_workflow" \
				--source-ref "$expected_source_ref" \
				--source-digest "$commit" \
				--predicate-type "https://slsa.dev/provenance/v1" \
				--deny-self-hosted-runners >/dev/null 2>&1; then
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
	echo "verify-release: OK (checksums, manifest, dependencies, SBOM, exact signature identity, bound attestations)"
else
	echo "verify-release: OK (checksums, manifest, dependencies, SBOM; authenticity not checked without --strict)"
fi
