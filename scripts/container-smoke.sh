#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Runtime smoke test for the built image: non-root, read-only root filesystem,
# writable evidence volume, health probe, and SIGTERM shutdown.
# Requires Docker and an image tagged watchman:ci.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

image="${WATCHMAN_IMAGE:-watchman:ci}"
container="watchman-smoke-$$"
tmp="$(mktemp -d)"
chowned=0

cleanup() {
	docker rm -f "$container" >/dev/null 2>&1 || true
	if [[ "$chowned" == "1" && "$(id -u)" != "0" ]]; then
		sudo rm -rf "$tmp"
	else
		rm -rf "$tmp"
	fi
}
trap cleanup EXIT

if ! docker image inspect "$image" >/dev/null 2>&1; then
	echo "container-smoke: image $image not found" >&2
	exit 1
fi

mkdir -p "$tmp/secrets" "$tmp/evidence" "$tmp/queue"
go run ./cmd/watchman signing keygen --purpose receipt-signing --out "$tmp/signing" >/dev/null
mv "$tmp/signing.key.json" "$tmp/secrets/signing_key"
chmod 700 "$tmp/secrets"
chmod 600 "$tmp/secrets/signing_key"

cat >"$tmp/watchman.yaml" <<'YAML'
version: 1
mode: balanced
enforce: true
fetch_proxy:
  listen: 0.0.0.0:8888
logging:
  format: json
  output: stderr
  level: info
evidence:
  enabled: true
  storage_path: /var/lib/watchman/evidence
  signing_key_path: /run/secrets/signing_key
  fail_policy: fail_closed
YAML
chmod 644 "$tmp/watchman.yaml"

# The container UID owns the writable volumes and the secret files.
chown_tree() {
	if [[ "$(id -u)" == "0" ]]; then
		chown -R "$@"
	else
		sudo chown -R "$@"
	fi
}
chmod 700 "$tmp/evidence" "$tmp/queue"
chowned=1
# The container reads the mounted config as uid 65532; config trust checks
# require root, the process uid, or watchman-proxy as owner.
chown_tree 65532:65532 "$tmp/watchman.yaml" "$tmp/evidence" "$tmp/queue" "$tmp/secrets"

docker run -d --name "$container" \
	--user 65532:65532 \
	--read-only \
	--cap-drop ALL \
	--security-opt no-new-privileges:true \
	--pids-limit 256 \
	--tmpfs /tmp:rw,size=16m \
	-v "$tmp/watchman.yaml:/etc/watchman/watchman.yaml:ro" \
	-v "$tmp/secrets:/run/secrets:ro" \
	-v "$tmp/evidence:/var/lib/watchman/evidence" \
	-v "$tmp/queue:/var/lib/watchman/queue" \
	"$image" >/dev/null

user="$(docker inspect -f '{{.Config.User}}' "$container")"
readonly="$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$container")"
if [[ "$user" != "65532:65532" ]]; then
	echo "container-smoke: unexpected container user '$user'" >&2
	docker logs "$container" >&2 || true
	exit 1
fi
if [[ "$readonly" != "true" ]]; then
	echo "container-smoke: root filesystem is not read-only" >&2
	exit 1
fi

healthy=0
for _ in $(seq 1 40); do
	status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container")"
	if [[ "$status" == "healthy" ]]; then
		healthy=1
		break
	fi
	if [[ "$status" == "unhealthy" ]]; then
		break
	fi
	sleep 2
done
if [[ "$healthy" != "1" ]]; then
	echo "container-smoke: container did not become healthy" >&2
	docker inspect -f '{{json .State.Health}}' "$container" >&2 || true
	docker logs "$container" >&2 || true
	exit 1
fi

docker exec "$container" /usr/local/bin/watchman health --liveness \
	--config /etc/watchman/watchman.yaml >/dev/null
docker exec "$container" /usr/local/bin/watchman health \
	--config /etc/watchman/watchman.yaml >/dev/null

if ! docker logs "$container" 2>&1 | grep -q "watchman proxy listening"; then
	echo "container-smoke: proxy did not start" >&2
	docker logs "$container" >&2 || true
	exit 1
fi

# SIGTERM must produce a graceful exit (status 0) within the stop timeout.
docker stop -t 30 "$container" >/dev/null
code="$(docker inspect -f '{{.State.ExitCode}}' "$container")"
if [[ "$code" != "0" ]]; then
	echo "container-smoke: exit code after SIGTERM was $code, want 0" >&2
	exit 1
fi

echo "container-smoke: OK (non-root, read-only rootfs, healthy, graceful SIGTERM)"
