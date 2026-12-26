#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Negative and positive regression tests for scripts/verify-release.sh.
# Builds synthetic release directories and fake cosign/gh tools so every
# release-verification bypass can be exercised without network access.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
verify="$repo_root/scripts/verify-release.sh"
version="1.2.3"
commit="0123456789abcdef0123456789abcdef01234567"
repo="Sourojitbanerjee/WatchmanAI"
tag="v${version}"
identity="https://github.com/${repo}/.github/workflows/release.yml@refs/tags/${tag}"
issuer="https://token.actions.githubusercontent.com"
signer_workflow="${repo}/.github/workflows/release.yml"
source_ref="refs/tags/${tag}"
predicate="https://slsa.dev/provenance/v1"

tmp="$(mktemp -d)"
trap 'chmod -R u+w "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT

gen="$tmp/gen.py"
cat >"$gen" <<'PY'
import hashlib
import json
import os
import re
import shutil
import sys

targets = [
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("windows", "amd64"),
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")


def generate(dist, version, commit):
    if os.path.exists(dist):
        shutil.rmtree(dist)
    os.makedirs(dist)
    build_date = "2026-01-01T00:00:00Z"
    epoch = "1767225600"
    toolchain = "go1.26.12"
    artifacts = []
    for goos, goarch in targets:
        base = f"watchman_{version}_{goos}_{goarch}"
        suffix = ".zip" if goos == "windows" else ".tar.gz"
        archive = base + suffix
        sbom = base + ".cdx.json"
        with open(os.path.join(dist, archive), "w", encoding="utf-8") as fh:
            fh.write(f"synthetic archive {goos}/{goarch}\n")
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "watchman",
                    "version": version,
                    "properties": [
                        {"name": "watchman:source_revision", "value": commit},
                        {"name": "watchman:build_version", "value": version},
                    ],
                }
            },
            "components": [
                {
                    "type": "library",
                    "name": "github.com/example/dependency",
                    "version": "v1.0.0",
                }
            ],
        }
        write_json(os.path.join(dist, sbom), doc)
        artifacts.append(
            {
                "os": goos,
                "arch": goarch,
                "archive": archive,
                "archive_sha256": sha256(os.path.join(dist, archive)),
                "sbom": sbom,
                "sbom_sha256": sha256(os.path.join(dist, sbom)),
            }
        )
    deps = f"watchman_{version}_dependencies.txt"
    with open(os.path.join(dist, deps), "w", encoding="utf-8") as fh:
        fh.write("# Watchman dependency inventory\n")
        fh.write(f"version: {version}\n")
        fh.write(f"source_revision: {commit}\n")
        fh.write(f"go_toolchain: {toolchain}\n")
        fh.write("format: module_path version replacement module_sum\n\n")
        fh.write("github.com/example/dependency v1.0.0 - h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
    build_info = f"watchman_{version}_build-info.txt"
    with open(os.path.join(dist, build_info), "w", encoding="utf-8") as fh:
        fh.write(f"version: {version}\n")
        fh.write(f"source_revision: {commit}\n")
        fh.write(f"build_date_utc: {build_date}\n")
        fh.write(f"source_date_epoch: {epoch}\n")
        fh.write(f"go_toolchain: {toolchain}\n")
        fh.write('build_flags: -trimpath -buildvcs=false -ldflags="-s -w"\n')
        fh.write("sbom: cyclonedx-1.6-json\n")
        fh.write("dirty_tree: false\n")
    manifest = {
        "schema_version": 1,
        "project": "WatchmanAI",
        "version": version,
        "source_revision": commit,
        "build_date_utc": build_date,
        "source_date_epoch": int(epoch),
        "go_toolchain": toolchain,
        "dirty_tree": False,
        "build_info_file": build_info,
        "dependencies_file": deps,
        "dependencies_sha256": sha256(os.path.join(dist, deps)),
        "checksums_file": f"watchman_{version}_checksums.txt",
        "artifacts": artifacts,
    }
    write_json(os.path.join(dist, f"watchman_{version}_release-manifest.json"), manifest)
    with open(os.path.join(dist, f"watchman_{version}_checksums.txt.bundle"), "w", encoding="utf-8") as fh:
        fh.write("synthetic cosign bundle\n")
    rewrite_checksums(dist, version)


def rewrite_checksums(dist, version):
    names = sorted(
        name
        for name in os.listdir(dist)
        if name.startswith("watchman_")
        and not name.endswith("_checksums.txt")
        and not name.endswith(".bundle")
        and os.path.isfile(os.path.join(dist, name))
    )
    lines = []
    for name in names:
        lines.append(f"{sha256(os.path.join(dist, name))}  {name}\n")
    with open(os.path.join(dist, f"watchman_{version}_checksums.txt"), "w", encoding="utf-8") as fh:
        fh.writelines(lines)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def mutate(dist, action, version, commit):
    manifest_path = os.path.join(dist, f"watchman_{version}_release-manifest.json")
    build_info_path = os.path.join(dist, f"watchman_{version}_build-info.txt")
    deps_path = os.path.join(dist, f"watchman_{version}_dependencies.txt")
    checksums_path = os.path.join(dist, f"watchman_{version}_checksums.txt")
    if action == "dirty_bi_manifest":
        raw = open(build_info_path, encoding="utf-8").read().replace("dirty_tree: false", "dirty_tree: true")
        open(build_info_path, "w", encoding="utf-8").write(raw)
        manifest = load_json(manifest_path)
        manifest["dirty_tree"] = True
        write_json(manifest_path, manifest)
        rewrite_checksums(dist, version)
    elif action == "dirty_manifest":
        manifest = load_json(manifest_path)
        manifest["dirty_tree"] = True
        write_json(manifest_path, manifest)
        rewrite_checksums(dist, version)
    elif action == "dirty_build_info_manifest_clean":
        raw = open(build_info_path, encoding="utf-8").read().replace("dirty_tree: false", "dirty_tree: true")
        open(build_info_path, "w", encoding="utf-8").write(raw)
        rewrite_checksums(dist, version)
    elif action == "missing_checksum":
        lines = open(checksums_path, encoding="utf-8").readlines()
        open(checksums_path, "w", encoding="utf-8").writelines(
            line for line in lines if not line.endswith(f"watchman_{version}_linux_amd64.cdx.json\n")
        )
    elif action == "duplicate_checksum":
        lines = open(checksums_path, encoding="utf-8").readlines()
        open(checksums_path, "w", encoding="utf-8").writelines(lines + [lines[0]])
    elif action == "unexpected_file":
        open(os.path.join(dist, f"watchman_{version}_extra.txt"), "w", encoding="utf-8").write("extra\n")
    elif action == "unexpected_checksum":
        extra = os.path.join(dist, f"watchman_{version}_extra.txt")
        open(extra, "w", encoding="utf-8").write("extra\n")
        with open(checksums_path, "a", encoding="utf-8") as fh:
            fh.write(f"{sha256(extra)}  watchman_{version}_extra.txt\n")
    elif action == "checksum_mismatch":
        archive = os.path.join(dist, f"watchman_{version}_linux_amd64.tar.gz")
        with open(archive, "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
    elif action == "missing_artifact":
        os.remove(os.path.join(dist, f"watchman_{version}_linux_amd64.cdx.json"))
    elif action == "symlink_archive":
        linux = os.path.join(dist, f"watchman_{version}_linux_amd64.tar.gz")
        darwin = os.path.join(dist, f"watchman_{version}_darwin_amd64.tar.gz")
        os.remove(linux)
        os.symlink(darwin, linux)
        manifest = load_json(manifest_path)
        for entry in manifest["artifacts"]:
            if entry["os"] == "linux" and entry["arch"] == "amd64":
                entry["archive_sha256"] = sha256(darwin)
        write_json(manifest_path, manifest)
        rewrite_checksums(dist, version)
    elif action == "manifest_commit":
        manifest = load_json(manifest_path)
        manifest["source_revision"] = "f" * 40
        write_json(manifest_path, manifest)
        rewrite_checksums(dist, version)
    elif action == "deps_header_commit":
        raw = open(deps_path, encoding="utf-8").read().replace(f"source_revision: {commit}", "source_revision: " + "f" * 40)
        open(deps_path, "w", encoding="utf-8").write(raw)
        manifest = load_json(manifest_path)
        manifest["dependencies_sha256"] = sha256(deps_path)
        write_json(manifest_path, manifest)
        rewrite_checksums(dist, version)
    elif action == "sbom_revision":
        sbom_path = os.path.join(dist, f"watchman_{version}_linux_amd64.cdx.json")
        doc = load_json(sbom_path)
        for prop in doc["metadata"]["component"]["properties"]:
            if prop["name"] == "watchman:source_revision":
                prop["value"] = "f" * 40
        write_json(sbom_path, doc)
        manifest = load_json(manifest_path)
        for entry in manifest["artifacts"]:
            if entry["os"] == "linux" and entry["arch"] == "amd64":
                entry["sbom_sha256"] = sha256(sbom_path)
        write_json(manifest_path, manifest)
        rewrite_checksums(dist, version)
    elif action == "deps_hash":
        with open(deps_path, "a", encoding="utf-8") as fh:
            fh.write("github.com/example/another v2.0.0 - h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
        lines = open(checksums_path, encoding="utf-8").readlines()
        out = []
        for line in lines:
            if line.endswith(f"watchman_{version}_dependencies.txt\n"):
                out.append(f"{sha256(deps_path)}  watchman_{version}_dependencies.txt\n")
            else:
                out.append(line)
        open(checksums_path, "w", encoding="utf-8").writelines(out)
    elif action == "manifest_duplicate_key":
        raw = open(manifest_path, encoding="utf-8").read()
        raw = raw.replace('"project": "WatchmanAI",', '"project": "WatchmanAI",\n  "project": "WatchmanAI",', 1)
        open(manifest_path, "w", encoding="utf-8").write(raw)
        rewrite_checksums(dist, version)
    elif action == "missing_bundle":
        os.remove(os.path.join(dist, f"watchman_{version}_checksums.txt.bundle"))
    elif action == "corrupt_manifest_json":
        open(manifest_path, "w", encoding="utf-8").write("{not-json\n")
        rewrite_checksums(dist, version)
    else:
        raise SystemExit(f"unknown action: {action}")


if __name__ == "__main__":
    if sys.argv[1] == "generate":
        generate(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "mutate":
        mutate(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    else:
        raise SystemExit("usage: gen.py generate|mutate ...")
PY

fakebin="$tmp/bin"
mkdir -p "$fakebin"
log="$tmp/tool.log"
: >"$log"
cat >"$fakebin/cosign" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'INVOKE cosign\n' >>"${FAKE_TOOL_LOG:?}"
printf '%s\n' "$@" >>"${FAKE_TOOL_LOG:?}"
if [[ "${FAKE_COSIGN_FAIL:-0}" == "1" ]]; then exit 1; fi
identity="" issuer="" bundle=""
file=""
while (($# > 0)); do
	case "$1" in
	--bundle) bundle="${2:-}"; shift 2 ;;
	--certificate-identity) identity="${2:-}"; shift 2 ;;
	--certificate-identity-regexp) echo "regex identity forbidden" >&2; exit 22 ;;
	--certificate-oidc-issuer) issuer="${2:-}"; shift 2 ;;
	*) file="$1"; shift ;;
	esac
done
[[ "$identity" == "${EXPECTED_IDENTITY:?}" ]] || { echo "identity mismatch: $identity" >&2; exit 23; }
[[ "$issuer" == "${EXPECTED_ISSUER:?}" ]] || { echo "issuer mismatch: $issuer" >&2; exit 24; }
[[ -f "$bundle" && ! -L "$bundle" ]] || { echo "bad bundle" >&2; exit 25; }
[[ "$file" == */watchman_${EXPECTED_VERSION}_checksums.txt ]] || { echo "wrong file: $file" >&2; exit 26; }
[[ -f "$file" ]] || { echo "missing checksum file" >&2; exit 27; }
SH
cat >"$fakebin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'INVOKE gh\n' >>"${FAKE_TOOL_LOG:?}"
printf '%s\n' "$@" >>"${FAKE_TOOL_LOG:?}"
if [[ "${FAKE_GH_FAIL:-0}" == "1" ]]; then exit 1; fi
[[ "${1:-}" == "attestation" && "${2:-}" == "verify" ]] || { echo "unexpected gh command" >&2; exit 31; }
artifact="${3:-}"
shift 3
[[ -n "$artifact" && -f "$artifact" && ! -L "$artifact" ]] || { echo "bad artifact: $artifact" >&2; exit 32; }
if [[ -n "${FAKE_GH_FAIL_ARTIFACT:-}" && "$(basename "$artifact")" == "$FAKE_GH_FAIL_ARTIFACT" ]]; then
	echo "simulated attestation failure" >&2
	exit 33
fi
repo="" signer="" ref="" digest="" predicate="" deny=0
while (($# > 0)); do
	case "$1" in
	--repo) repo="${2:-}"; shift 2 ;;
	--signer-workflow) signer="${2:-}"; shift 2 ;;
	--source-ref) ref="${2:-}"; shift 2 ;;
	--source-digest) digest="${2:-}"; shift 2 ;;
	--predicate-type) predicate="${2:-}"; shift 2 ;;
	--deny-self-hosted-runners) deny=1; shift ;;
	*) echo "unexpected gh argument: $1" >&2; exit 34 ;;
	esac
done
[[ "$repo" == "${EXPECTED_REPO:?}" ]] || { echo "repo mismatch: $repo" >&2; exit 35; }
[[ "$signer" == "${EXPECTED_SIGNER_WORKFLOW:?}" ]] || { echo "signer workflow mismatch" >&2; exit 36; }
[[ "$ref" == "${EXPECTED_SOURCE_REF:?}" ]] || { echo "source ref mismatch" >&2; exit 37; }
[[ "$digest" == "${EXPECTED_SOURCE_DIGEST:?}" ]] || { echo "source digest mismatch" >&2; exit 38; }
[[ "$predicate" == "${EXPECTED_PREDICATE:?}" ]] || { echo "predicate mismatch" >&2; exit 39; }
[[ "$deny" == "1" ]] || { echo "missing deny-self-hosted-runners" >&2; exit 40; }
SH
chmod +x "$fakebin/cosign" "$fakebin/gh" "$gen"

export PATH="$fakebin:$PATH"
export FAKE_TOOL_LOG="$log"
export EXPECTED_IDENTITY="$identity"
export EXPECTED_ISSUER="$issuer"
export EXPECTED_VERSION="$version"
export EXPECTED_REPO="$repo"
export EXPECTED_SIGNER_WORKFLOW="$signer_workflow"
export EXPECTED_SOURCE_REF="$source_ref"
export EXPECTED_SOURCE_DIGEST="$commit"
export EXPECTED_PREDICATE="$predicate"

fresh() {
	local name="$1"
	local dir="$tmp/$name"
	python3 "$gen" generate "$dir" "$version" "$commit"
	echo "$dir"
}

expect_ok() {
	local label="$1"
	shift
	if ! "$@" >"$tmp/out" 2>"$tmp/err"; then
		echo "FAIL: expected success ($label): $(cat "$tmp/out" "$tmp/err")" >&2
		exit 1
	fi
	echo "ok: accepts $label"
}

expect_fail() {
	local label="$1"
	shift
	if "$@" >"$tmp/out" 2>"$tmp/err"; then
		echo "FAIL: expected rejection ($label)" >&2
		cat "$tmp/out" "$tmp/err" >&2
		exit 1
	fi
	echo "ok: rejects $label"
}

# Valid full strict verification and exact tool argument binding.
valid="$(fresh valid)"
: >"$log"
expect_ok "valid strict release" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
[[ "$(grep -c '^INVOKE cosign$' "$log")" == "1" ]]
[[ "$(grep -c '^INVOKE gh$' "$log")" == "10" ]]
grep -qx -- '--certificate-identity' "$log"
grep -qxF -- "$identity" "$log"
grep -qxF -- "$issuer" "$log"
grep -qxF -- "$signer_workflow" "$log"
grep -qxF -- "$source_ref" "$log"
grep -qxF -- "$commit" "$log"
grep -qxF -- "$predicate" "$log"
grep -qx -- "--deny-self-hosted-runners" "$log"
! grep -q -- '--certificate-identity-regexp' "$log"
echo "ok: strict verifier uses exact identity, issuer, workflow, tag, digest, and predicate"

expect_ok "valid non-strict release" "$verify" --dir "$valid" --version "$version" --repo "$repo"

for action in \
	dirty_bi_manifest \
	dirty_manifest \
	dirty_build_info_manifest_clean \
	missing_checksum \
	duplicate_checksum \
	unexpected_file \
	unexpected_checksum \
	checksum_mismatch \
	missing_artifact \
	symlink_archive \
	manifest_commit \
	deps_header_commit \
	sbom_revision \
	deps_hash \
	manifest_duplicate_key \
	corrupt_manifest_json; do
	dir="$(fresh "case_$action")"
	python3 "$gen" mutate "$dir" "$action" "$version" "$commit"
	expect_fail "$action" "$verify" --dir "$dir" --version "$version" --repo "$repo" --commit "$commit"
done

# Strict-only local prerequisites and tool failures.
expect_fail "strict missing --commit" "$verify" --dir "$valid" --version "$version" --repo "$repo" --strict
expect_fail "tag not bound to version" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --tag v9.9.9 --strict
expect_fail "wrong issuer" env EXPECTED_ISSUER="https://github.com/login/oauth" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
expect_fail "wrong signer identity" env EXPECTED_IDENTITY="https://github.com/${repo}/.github/workflows/release.yml@refs/heads/main" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
expect_fail "wrong signer workflow" env EXPECTED_SIGNER_WORKFLOW=".github/workflows/ci.yml" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
expect_fail "branch source ref attestation" env EXPECTED_SOURCE_REF="refs/heads/main" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
expect_fail "wrong source digest attestation" env EXPECTED_SOURCE_DIGEST="ffffffffffffffffffffffffffffffffffffffff" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
expect_fail "wrong attestation predicate" env EXPECTED_PREDICATE="https://slsa.dev/provenance/v0.2" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
expect_fail "cosign verification failure" env FAKE_COSIGN_FAIL=1 "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict
expect_fail "single attestation failure" env FAKE_GH_FAIL_ARTIFACT="watchman_${version}_linux_amd64.tar.gz" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict

missing_bundle="$(fresh missing_bundle)"
python3 "$gen" mutate "$missing_bundle" missing_bundle "$version" "$commit"
expect_fail "missing cosign bundle" "$verify" --dir "$missing_bundle" --version "$version" --repo "$repo" --commit "$commit" --strict

# Missing strict tools must fail closed while local validation still works.
notools="$tmp/notools"
mkdir -p "$notools"
python3_path="$(command -v python3)"
ln -s "$python3_path" "$notools/python3"
ln -s "$(command -v basename)" "$notools/basename"
ln -s "$(command -v sed)" "$notools/sed"
expect_fail "missing cosign and gh in strict mode" env PATH="$notools" "$verify" --dir "$valid" --version "$version" --repo "$repo" --commit "$commit" --strict

echo "test-verify-release: all checks passed"
