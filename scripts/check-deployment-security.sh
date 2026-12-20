#!/usr/bin/env bash
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Static security assertions over the container and Kubernetes assets.
# This is not a substitute for a cluster test; it catches regressions in the
# reviewed security posture.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail=0
note() {
	echo "deployment-security: $*" >&2
	fail=1
}

require() {
	local pattern="$1" file="$2" label="$3"
	if ! grep -Eq "$pattern" "$file"; then
		note "$label missing in $file"
	fi
}

forbid() {
	local pattern="$1" file="$2" label="$3"
	if grep -Eq "$pattern" "$file"; then
		note "$label found in $file"
	fi
}

# --- Dockerfile -----------------------------------------------------------
require '^USER 65532:65532$' Dockerfile "non-root USER"
require '^STOPSIGNAL SIGTERM$' Dockerfile "SIGTERM stop signal"
require 'HEALTHCHECK' Dockerfile "image healthcheck"
require 'CGO_ENABLED=0' Dockerfile "static build"
forbid '^USER (root|0)$' Dockerfile "root USER"
forbid ':latest' Dockerfile "mutable latest base tag"

# --- .dockerignore --------------------------------------------------------
for entry in '.git' 'secrets' '*.key' 'watchman.yaml'; do
	if ! grep -qxF -- "$entry" .dockerignore; then
		note ".dockerignore does not exclude $entry"
	fi
done

# --- Compose --------------------------------------------------------------
require 'read_only: true' compose.yaml "read-only root filesystem"
require 'cap_drop:' compose.yaml "capability drop"
require 'no-new-privileges:true' compose.yaml "no-new-privileges"
require 'stop_grace_period' compose.yaml "stop grace period"
require '255.0.0.1|127.0.0.1' compose.yaml "loopback-only published ports"
forbid 'privileged: true' compose.yaml "privileged container"
forbid 'network_mode: host' compose.yaml "host networking"
forbid '/var/run/docker.sock' compose.yaml "Docker socket mount"

# --- Kubernetes -----------------------------------------------------------
render="$(mktemp)"
trap 'rm -f "$render"' EXIT
kubectl kustomize deploy/kubernetes >"$render"

require 'kind: NetworkPolicy' "$render" "NetworkPolicy"
require 'readOnlyRootFilesystem: true' "$render" "read-only root filesystem"
require 'runAsNonRoot: true' "$render" "runAsNonRoot"
require 'seccompProfile:' "$render" "seccomp profile"
require 'type: Recreate' "$render" "single-writer rollout strategy"
require 'type: ClusterIP' "$render" "ClusterIP service"

replicas="$(grep -E '^  replicas:' "$render" | head -n1 | awk '{print $2}')"
if [[ "$replicas" != "1" ]]; then
	note "Deployment replicas is '$replicas', must be 1 (single evidence writer)"
fi

forbid 'privileged: true' "$render" "privileged container"
forbid 'hostNetwork: true' "$render" "host networking"
forbid 'hostPID: true' "$render" "host PID namespace"
forbid 'hostIPC: true' "$render" "host IPC namespace"
forbid '/var/run/docker.sock' "$render" "Docker socket mount"
forbid 'type: LoadBalancer' "$render" "public load balancer"
forbid 'type: NodePort' "$render" "NodePort service"
forbid 'automountServiceAccountToken: true' "$render" "API token automount"

if ! grep -Eq 'livenessProbe:' "$render" || ! grep -Eq 'readinessProbe:' "$render"; then
	note "missing liveness or readiness probe"
fi

# --- Runtime config -------------------------------------------------------
awk '/watchman.yaml: \|/{f=1;next} f{sub(/^    /,"");print}' \
	deploy/kubernetes/configmap.yaml >/tmp/watchman-k8s-config.yaml
if ! go run ./cmd/watchman check -c /tmp/watchman-k8s-config.yaml >/dev/null 2>&1; then
	note "Kubernetes ConfigMap runtime configuration does not validate"
fi
require 'fail_policy: fail_closed' /tmp/watchman-k8s-config.yaml "fail_closed evidence policy"
rm -f /tmp/watchman-k8s-config.yaml

if ! go run ./cmd/watchman check -c deploy/docker/watchman.yaml.example >/dev/null 2>&1; then
	note "Docker example runtime configuration does not validate"
fi
require 'fail_policy: fail_closed' deploy/docker/watchman.yaml.example "fail_closed evidence policy"

if ((fail != 0)); then
	echo "deployment-security: FAILED" >&2
	exit 1
fi

echo "deployment-security: OK"
