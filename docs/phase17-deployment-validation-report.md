# Phase 17 — Container and Kubernetes Runtime Validation Report

Date: 2026-12-24

Scope: Docker image and container runtime, Docker Compose, container supply
chain (OCI archive, SBOM, digests, dependency inventory), Kubernetes on a live
local cluster, and failure behavior.

This report records what was executed and observed on one machine. It does not
claim production readiness. All cluster results are from a single-node local
kind cluster with kindnet and local-path storage.

## 1. Environment and versions

| Component | Observed value |
|-----------|----------------|
| Host | macOS 27.3 (build 26C62), Darwin 27.3.0 arm64, Apple M2 |
| Go | go1.26.12 darwin/arm64 |
| Docker Desktop | 4.99.0 (started for this validation) |
| Docker Engine | client/server 29.9.3, API 1.56, linux/arm64, overlayfs, cgroup v2 |
| Container runtime in Docker Desktop | containerd 2.4.2, runc 1.5.2 |
| Docker Compose | v5.7.0 |
| Docker Buildx | v0.38.1 |
| kubectl / Kustomize | v1.36.1 / v5.8.1 |
| kind | v0.34.0-alpha (`/tmp/kind`) |
| Kubernetes node | v1.38.0, `watchman-phase17-control-plane`, Debian GNU/Linux 13 (trixie), arm64 |
| Node runtime | containerd 2.4.3, kubelet v1.38.0 |
| Cluster network / storage | default kindnet CNI, `standard` StorageClass = `rancher.io/local-path` |
| SBOM tool | `go run github.com/anchore/syft/cmd/syft@v1.57.0` |
| Not available | preinstalled `syft`, `cosign`, `gh`, `cyclonedx-gomod`, `skopeo`, `oras`, `kubeconform` |

Source state: `HEAD` = `3dd9de734921f71120737e29e960dd2c3a2884ca`. The working
tree was dirty (uncommitted Stage 16/17 changes and existing docs/website
changes). Images were built with `VERSION=phase17` and `GIT_COMMIT` set to that
HEAD. They are validation artifacts with a dirty build tree, not signed release
artifacts.

## 2. Part A — Docker

### Build and image inspection

```bash
docker build --pull \
  --build-arg VERSION=phase17 \
  --build-arg GIT_COMMIT="$(git rev-parse HEAD)" \
  --build-arg BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -t watchman:phase17 .
```

- First build before digest pinning succeeded: image ID
  `sha256:5d01f05f7edb0d0852e352c50c5b501bdd895ed4dbd1fa86219f4f3b15108512`.
- Rebuild after digest pinning and `.dockerignore` changes succeeded (exit 0).
  Build context transfer was `38.75kB`; image ID
  `sha256:d4e2e5e745770e05ca6fbd2448089c01a7e2920647a6db25af81aa129e2fb7f2`,
  size `22,168,219` bytes, user `65532:65532`, labels version `phase17`,
  revision `3dd9de...`, source repository, license `Apache-2.0`.
- Entrypoint `/usr/local/bin/watchman`, default command
  `run --config /etc/watchman/watchman.yaml`; image `HEALTHCHECK` is
  `watchman health --liveness --config /etc/watchman/watchman.yaml`.
- Dockerfile default base images are pinned by multi-architecture index digest:
  - `golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0`
  - `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab`
- `.dockerignore` excludes `.git`, `.github`, `website`, `node_modules`, local
  config/secrets/evidence/queue, tests and archives.

Image rootfs inspection (exported with `docker create`/`docker cp` and listed):

- Runtime stage contains only `/usr/local/bin/watchman` (~15 MB static binary)
  plus distroless base content (CA certificates, account files, timezone data,
  license files).
- No shell, package manager, compiler, source tree, Docker socket, config,
  secrets, or evidence directory is present in the image.
- Layer inspection of the multi-architecture OCI archive showed 14 runtime layers
  per platform and no unexpected application files.
- No secret-like files were found in the rootfs listing or SBOM text scan.

### Container runtime

A standalone container was started on the first image build (the rebuilt image
was exercised through Compose and the failure tests below):

```bash
docker run -d --name watchman-phase17 \
  --user 65532:65532 --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 256 --memory 512m --cpus 1 \
  --tmpfs /tmp:rw,size=16m \
  -v /tmp/phase17-runtime/watchman.yaml:/etc/watchman/watchman.yaml:ro \
  -v /tmp/phase17-runtime/secrets:/run/secrets:ro \
  -v /tmp/phase17-runtime/evidence:/var/lib/watchman/evidence \
  -v /tmp/phase17-runtime/queue:/var/lib/watchman/queue \
  -p 127.0.0.1:18888:8888 -p 127.0.0.1:18081:8081 \
  -p 127.0.0.1:19090:9090 watchman:phase17
```

Observed results:

| Check | Result |
|-------|--------|
| Starts and listens | Logs: proxy on `[::]:8888`, admin API on `[::]:8081`; container running |
| Non-root | `docker top` shows user `65532`; image user `65532:65532` |
| Capabilities / privilege | `CapDrop=["ALL"]`, `CapAdd=null`, `privileged=false`, `no-new-privileges:true`, default seccomp, private IPC, no host namespaces |
| Resource limits | memory 512 MiB, CPU 1, PIDs 256 applied |
| Read-only rootfs | `watchman signing keygen --out /usr/local/bin/should-fail` failed: `open /usr/local/bin/.tmp-watchman-...: read-only file system`, exit 1 |
| Filesystem permissions | Host-mounted evidence created `segments/` as 0700 and `seg-000001.jsonl` as 0600; queue 0700; Docker Desktop exposes bind mounts to the container as uid/gid 65532 |
| Healthcheck | Docker status became `healthy`; health log entries show `live` with exit code 0 |
| Readiness | `watchman health --config ...` returned `status: ready`, exit 0; config, evidence storage, signing key OK; remote delivery skipped (disabled); telemetry warning for authenticated metrics |
| Proxy behavior | `/healthz` 200; metadata URL blocked with HTTP 403 `ssrf_metadata`; `https://example.com/` allowed with HTTP 200 |
| Auth | Admin API 401 without bearer token, 200 with `admin_token`; metrics 401 without token, 200 with `metrics_token` |
| Evidence persistence | Host evidence directory contained a signed chain; `watchman evidence verify ... --pub signing.pub --require-signature` returned `VALID: 3/3 events`, `ChainIntact=true AuthenticityVerified=true` |
| Graceful shutdown | `docker stop -t 30 watchman-phase17` exit 0; container exit code 0, OOMKilled false |
| Restart behavior | `docker start` returned to `live`/`ready`; evidence still `VALID: 3/3` |
| Crash behavior | `docker kill -s KILL` exit code 137; `docker start` returned to ready; evidence still `VALID: 3/3` |

### Configuration and secret failure cases

| Test | Command pattern | Observed result |
|------|-----------------|-----------------|
| Evidence permissions too open | evidence dir mode 0755 mounted read/write; `watchman health` | `not_ready`, exit 1: `evidence_storage: fail (evidence storage permissions are too open (want 0700))` |
| Missing config | `watchman run --config /etc/watchman/missing.yaml` | exit 1: `loading config ... no such file or directory` |
| Missing admin token | secret dir without `admin_token`; `watchman health` | exit 2: `reading kill_switch.api_token_file "/run/secrets/admin_token": ... no such file or directory` |
| Invalid signing key | `signing_key` containing `not-a-key`; `watchman health` | `not_ready`, exit 1: `signing_key: fail (signing key is not usable)` |

### Disk-full simulation (Docker, 64 KiB tmpfs)

A container was run with `--tmpfs /var/lib/watchman/evidence:rw,size=64k,mode=0700,uid=65532,gid=65532`.
Blocked metadata requests were sent until the tmpfs filled. Observed:

- Logs recorded `evidence_persist_error` and `write ... seg-000001.jsonl: no space left on device`.
- A previously allowed request to `https://example.com/` then returned
  `HTTP 403` with
  `{"blocked":true,"reason":"evidence_failure","layer":"evidence"}` (fail-closed).
- `watchman health` returned `not_ready`, exit 1:
  `evidence_storage: fail (evidence storage write probe failed)`.
- A blocked metadata request still returned its policy block reason; policy
  enforcement remained authoritative.

### Network restrictions

- Docker default bridge egress is intentionally allowed (the proxy must reach
  upstream destinations); no host networking, no Docker socket mount, no
  privileged mode, ports published only on `127.0.0.1`.
- Watchman SSRF policy blocked cloud metadata (`169.254.169.254`) with
  `X-Watchman-Block-Reason: ssrf_metadata`.
- An unresolvable hostname (`https://nonexistent.invalid/`) was blocked with
  `ssrf_private_ip` (DNS failure classified as an SSRF block) rather than
  forwarding traffic.
- Admin/metrics endpoints require bearer tokens; tokens were supplied only as
  read-only files under `/run/secrets`.

## 3. Part B — Docker Compose

Temporary project-root `watchman.yaml` and `secrets/` were created from the
test assets (both ignored and removed after the test). Named volumes
`watchman_watchman-evidence` and `watchman_watchman-queue` were pre-created and
prepared:

```bash
docker volume create watchman_watchman-evidence
docker volume create watchman_watchman-queue
docker run --rm \
  -v watchman_watchman-evidence:/e -v watchman_watchman-queue:/q \
  busybox:1.38.0 sh -c \
  'chown -R 65532:65532 /e /q && chmod 0700 /e /q'
```

Compose validation and deployment:

```bash
WATCHMAN_IMAGE=watchman:phase17 \
WATCHMAN_PROXY_PORT=28888 WATCHMAN_ADMIN_PORT=28081 \
WATCHMAN_METRICS_PORT=29090 docker compose config
WATCHMAN_IMAGE=watchman:phase17 \
WATCHMAN_PROXY_PORT=28888 WATCHMAN_ADMIN_PORT=28081 \
WATCHMAN_METRICS_PORT=29090 docker compose up -d --no-build
```

Observed results:

| Check | Result |
|-------|--------|
| Configuration loading | `docker compose config` exit 0; rendered image, user, read-only rootfs, cap drop, no-new-privileges, init true, pids/memory/CPU, env, bind mounts, named volumes, tmpfs, healthcheck, loopback ports, restart policy |
| Environment variables | `WATCHMAN_IMAGE`, proxy/admin/metrics port overrides took effect in rendered config and actual port bindings (`28888/28081/29090`) |
| Persistent volumes | Both named volumes owned 65532:65532 mode 0700; evidence stored in the named volume; copied-out evidence verified `VALID: 3/3` |
| Restart policy | `unless-stopped` present on container. A process SIGTERM sent from a helper sharing the pod PID namespace caused exit 0 and automatic restart (`RestartCount=1`, healthy again). A manual `docker kill` did **not** auto-restart (Docker treats it as a manual stop; RestartCount remained 0 after 20 s), and `docker compose start` was required. |
| Health check | Container reached `healthy`; `/healthz` 200 through mapped port |
| Service dependencies | Single service, no `depends_on`; readiness depends on config, evidence storage, signing key, and fail-closed queue capacity |
| Network isolation | Compose created dedicated bridge network `watchman_default` (`internal=false`, needed for upstream egress); published ports bound to `127.0.0.1` only (`lsof` showed `127.0.0.1:28888`); no host network |
| Log handling | JSON logs on stderr visible through `docker compose logs`; no rotation/aggregation configured (default Docker json-file logging) |
| Proxy/auth | `/healthz` 200; SSRF metadata request 403 `ssrf_metadata`; allowed example.com 200; metrics 401 without token and 200 with token |
| Stop/start | `docker compose stop` succeeded; `docker compose start` returned to HTTP 200 |
| Volume persistence across recreate | `docker compose down` (without `-v`) preserved volumes and volume contents; `docker compose up -d --no-build` reattached them; new blocked request appended; evidence verified `VALID: 4/4` |

Cleanup detail observed: Compose warned that the pre-created volumes were not
created by Compose, and `docker compose down -v` skipped them. They were removed
manually with `docker volume rm` after the test. This behavior is now documented
in `docs/deployment-docker.md`.

## 4. Part C — Container supply chain

### OCI archive and digest metadata

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  --metadata-file /tmp/phase17-container-metadata.json \
  --build-arg VERSION=phase17 \
  --build-arg GIT_COMMIT="$(git rev-parse HEAD)" \
  --build-arg BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --output type=oci,dest=/tmp/phase17-container.oci.tar \
  -t watchman:phase17-multiarch .
```

| Artifact / field | Value |
|-------------------|-------|
| OCI archive | `/tmp/phase17-container.oci.tar`, 10 MB |
| OCI archive SHA-256 | `1e8ed002d3b6e594ec2c74053fc6f567199fac387821d45055822ce1316bd722` |
| Multi-arch index digest | `sha256:2a5de00a49a41cb49b1e0378d421621b306d9a8a12738166e3737491fd9ee1fd` |
| `linux/amd64` manifest / config | `sha256:f27be03d07af50196a940060b3cce7ddd2909f4c409ee7bb6f152beead18a568` / `sha256:c805425c7d719e14a18d5533a663a37826e991fce4ffc907db97f4a848d2ab1f` |
| `linux/arm64` manifest / config | `sha256:d19908c338b92099040256bfb3f2ef3160131076a4bed062ba2efba5d68cda7a` / `sha256:7c7684033f9272b2a4177940362883fd7f59636964934f2e7325ae6f170b628c` |
| Attestation manifests in index | `sha256:218cae9babc32275e16a096422d36895937e19098669a080d40d932bb5c6bd8f`, `sha256:85c9f09efe4ce51f581fb8d1c41ca47bd6acfcff055f4885c14766a3437d277d` |
| Buildx metadata SHA-256 | `52d625c6731378389692d787d242a726af8a204698348dc1cd4a484dcc3053c0` |
| Buildx `containerimage.digest` | `sha256:2a5de00a49a41cb49b1e0378d421621b306d9a8a12738166e3737491fd9ee1fd` |
| Base image materials recorded in metadata | Go builder and distroless runtime index digests from section 2 |

OCI structural check: parsed `index.json`, walked the image index, both platform
manifests, configs, and layers; all 39 referenced descriptors existed and their
SHA-256 matched the blob names. Each platform manifest had 14 layers. The OCI
archive contains two extra Buildx attestation manifests with `unknown` platform.

### SBOM

```bash
go run github.com/anchore/syft/cmd/syft@v1.57.0 \
  scan oci-archive:/tmp/phase17-container.oci.tar \
  -o cyclonedx-json=/tmp/phase17-container.cdx.json
```

Observed SBOM results:

- Valid JSON; `bomFormat: CycloneDX`, `specVersion: 1.7`; SHA-256
  `b61224d7f090176c963908a7cf6a51d4e604b02552937248254b1d8d43f76793`.
- 965 components: 14 `library`, 1 `operating-system`, 950 `file` entries.
- SBOM `metadata.component` describes the OCI archive with version equal to the
  `linux/arm64` image manifest digest
  `sha256:d19908c338b92099040256bfb3f2ef3160131076a4bed062ba2efba5d68cda7a`.
  It does not carry the Watchman release version string.
- Includes the embedded Go dependency set (`gobwas/httphead`, `gobwas/ws`,
  `cobra`, `pflag`, `x/net`, `x/text`, `yaml.v3`, `stdlib go1.26.12`), the
  Watchman module entry (`version UNKNOWN`), and distroless Debian 12 packages
  (`base-files`, `ca-certificates`, `media-types`, `netbase`, `tzdata`).
- License evidence is incomplete: 959 components (mostly `file` entries) had no
  license field. The SBOM is a dependency/content inventory, not a legal review
  or vulnerability scan.
- `syft` reported its tool version as `[not provided]` in the document; the
  pinned command used was `v1.57.0`.
- Text scan for secret-like strings (`admin_token`, `signing_key`, private-key
  headers, `password`, `secret`) found no matches.

### Dependency inventory

Generated in the same format as `scripts/release-build.sh`:

```bash
{
  echo "# Watchman dependency inventory"
  echo "version: phase17"
  echo "source_revision: $(git rev-parse HEAD)"
  echo "go_toolchain: $(go version | awk '{print $3}')"
  echo "format: module_path version replacement module_sum"
  echo
  LC_ALL=C go list -m -f '{{if not .Main}}{{.Path}} {{.Version}} {{if .Replace}}{{.Replace.Path}}@{{.Replace.Version}}{{else}}-{{end}} {{.Sum}}{{end}}' all \
    | sed '/^[[:space:]]*$/d' | LC_ALL=C sort
} > /tmp/phase17-dependencies.txt
```

- Inventory: 20 module lines (full module graph, including test/tooling
  indirects); SHA-256
  `211eca493ddd1fbf4879f627f90da3f489384e1fba3d11e8520bd82fcaf61d2d`.
- `go version -m` on the extracted image binary showed Go 1.26.12 and 7
  embedded dependencies: `gobwas/httphead v0.1.0`, `gobwas/ws v1.5.0`, `cobra
  v1.10.2`, `pflag v1.0.9`, `x/net v0.64.0`, `x/text v0.44.0`, `yaml.v3
  v3.0.1`, plus `CGO_ENABLED=0`, `-trimpath`, `GOARCH=arm64`.
- Combined digest file created in the release-workflow format:
  `/tmp/phase17-container-digests.txt` covering archive, SBOM, metadata, and
  dependency inventory.

Supply-chain limits: no registry push, no cosign signature, no GitHub artifact
attestation, and no release-workflow run were performed. The local OCI/SBOM
artifacts are unsigned and unattested. The release workflow's multi-architecture
path was followed locally, but only the `linux/arm64` image was executed.

## 5. Part D — Kubernetes

### Cluster, configuration fixes, and deployment

Cluster: one-node kind cluster `watchman-phase17` (kind v0.34.0-alpha, node image
`gcr.io/k8s-staging-kind/node:v1.38.0`, Kubernetes v1.38.0, kubeconfig
`/tmp/phase17-kubeconfig`). The initial apply exposed two real manifest bugs,
which were fixed without weakening any security context:

1. **Init container `chmod` failed with `Operation not permitted`.** The init
   container runs as uid 0 with only `CAP_CHOWN` (no `CAP_FOWNER`). Its original
   script ran `chown 65532:65532` before `chmod 0600`/`0700`, so the subsequent
   `chmod` was performed by a non-owner without `CAP_FOWNER`. A second run also
   failed on the existing PV because the directory was already owned by 65532.
   Fix in `deploy/kubernetes/deployment.yaml`: for each file/directory, run
   `chown 0:0`, then `chmod`, then `chown 65532:65532`. Capabilities and
   security contexts are unchanged.
2. **ConfigMap symlink rejected.** Watchman's config loader rejects symlinked
   config files; Kubernetes ConfigMap volume keys are symlinks. Fix: mount
   `watchman.yaml` with `subPath: watchman.yaml`, presenting a regular
   read-only file. ConfigMap edits now require pod recreation.

After the fixes:

```bash
kubectl -n watchman create secret generic watchman-secrets \
  --from-file=admin_token=... --from-file=signing_key=... \
  --from-file=remote_token=... --from-file=metrics_token=... \
  --from-file=siem_token=...
kubectl apply -k deploy/kubernetes
kubectl -n watchman rollout status deployment/watchman
```

Observed results:

| Check | Result |
|-------|--------|
| Deployment | `kubectl apply -k deploy/kubernetes` exit 0; rollout succeeded; pod `1/1 Running`, init `prepare-runtime` Completed; `replicas: 1`, strategy `Recreate`, `terminationGracePeriodSeconds: 30` |
| Namespace isolation | `watchman` namespace with `pod-security.kubernetes.io/enforce: baseline` (plus audit/warn `restricted`). `kubectl apply` warned that the root/CHOWN init container violates `restricted` quota/audit labels; `baseline` admits it. Watchman container meets `restricted`: `runAsNonRoot: true`, uid/gid 65532, `seccompProfile: RuntimeDefault`, no privilege escalation, read-only rootfs, `drop: ALL` |
| Init container | Root uid/gid 0, read-only rootfs, `allowPrivilegeEscalation: false`, `drop: ALL`, `add: CHOWN` only; requests 10m/16Mi, limits 100m/64Mi; new idempotent ownership/mode preparation; copies Secrets to memory-backed `/run/secrets` with mode 0600 owner 65532 |
| ServiceAccount | `watchman`, `automountServiceAccountToken: false`; no token volume in pod; RBAC checks returned `no` for get/list/create of secrets, pods, configmaps, services; no RoleBindings or ClusterRoleBindings reference the account |
| Service | ClusterIP only, port 8888; no LoadBalancer/NodePort; admin 8081 and metrics 9090 not in Service |
| Resource limits | Main container requests 100m CPU / 128Mi memory; limits 1 CPU / 512Mi memory; init container limits present; applied in pod spec |
| Secret mounting | Secret files copied by init to `/run/secrets` (0600, 65532); Watchman readiness reported signing key loaded and config/auth functioning; auth tests returned 401 without token and 200 with token for admin/metrics via `kubectl port-forward` |
| Readiness/liveness/startup probes | Exec probes configured; manual `watchman health --liveness` returned `live` exit 0 and `watchman health` returned `status: ready` exit 0; Kubernetes startup/readiness/liveness probes observed passing on healthy pod; after an invalid Secret, the main container exited with signing-key error before readiness |
| PVCs | `watchman-evidence` 10Gi and `watchman-queue` 2Gi, RWO, bound by `standard` local-path dynamically after first consumer; both Bound |
| Evidence storage | Init prepared directories 0700/65532; events from proxied requests persisted; evidence copied out with tar and verified on host using **strict** permissions: `VALID: 5/5` and after concurrent-writer test `VALID: 10/10`, chain continuous, Ed25519 authenticated |
| Pod restart | Deleted pod UID `7e922874...`; Deployment created replacement UID `0d087d96...` on the same PVs (`pvc-2f6be187...`, `pvc-7b466ac6...`); replacement became Ready; agent request through Service worked; evidence persisted and verified |
| Single-writer | Manifest enforces `replicas: 1`, `Recreate`, `ReadWriteOnce`. However a second pod mounting the same evidence/queue PVCs **started successfully and listened**, and its append succeeded. Both primary and second writer wrote events through their own proxies; chain verification still passed `VALID: 10/10`. The runtime lock is per-write `flock`, not a lifetime-exclusive lock. The claim that a second writer fails to start was inaccurate and docs were corrected. |

### NetworkPolicy enforcement (actual controlled workloads)

The NetworkPolicy was tested with pods in three separate namespaces:

- `phase17-agent`, labeled `watchman.io/agents=true`
- `phase17-unlabeled`, no agent label
- `monitoring`, labeled `kubernetes.io/metadata.name=monitoring`

Client probes used the `watchman` Service DNS name on 8888 and the Watchman pod
IP on 8081/9090. Egress probes ran from an ephemeral restricted container in the
Watchman pod network namespace (`kubectl debug --profile=restricted`; the default
debug profile added `SYS_PTRACE` and was correctly rejected by PodSecurity
`baseline`).

| Direction / test | Result |
|------------------|--------|
| Agent namespace → proxy 8888 | Allowed; `GET /healthz` returned `{"status":"ok","service":"watchman"}`, rc 0 |
| Unlabeled namespace → proxy 8888 | Blocked; wget timed out |
| `monitoring` namespace → proxy 8888 | Blocked; timed out (only port 8888 from agent-labeled namespaces allowed) |
| Any client namespace → admin 8081 | Blocked (TCP connect failed from agent, unlabeled, monitoring) |
| `monitoring` → metrics 9090 | Allowed (TCP connect rc 0) |
| Agent/unlabeled → metrics 9090 | Blocked (TCP connect rc 1) |
| Watchman pod → DNS (kube-system :53) | Allowed; `nslookup example.com` succeeded via `10.96.0.10:53` |
| Watchman pod → public HTTPS 443 | Allowed; `https://example.com` fetch rc 0; `1.1.1.1:443` TCP rc 0 |
| Watchman pod → public HTTP 80 | Blocked; wget timed out |
| Watchman pod → link-local `169.254.169.254:80` | Blocked; TCP rc 1 |
| Watchman pod → private ClusterIP `10.96.0.1:443` | Blocked; TCP rc 1 |
| Watchman proxy fetch to metadata URL | Blocked by Watchman SSRF policy HTTP 403 `ssrf_metadata` |
| Watchman proxy fetch to `https://example.com/` | Allowed HTTP 200, event persisted |
| Watchman proxy fetch to unresolvable host | Blocked HTTP 403 `ssrf_private_ip`; pod remained Ready, restarts 0 |

IPv6 egress was not conclusively tested because the busybox probe lacked
permission for `ping -6`; the policy intentionally omits IPv6 allow rules, so
default-deny should block it on a CNI that enforces the rule. kindnet v20260820
enforced the IPv4 policy in this cluster.

## 6. Part E — Failure testing summary

| Failure | Environment | Result / evidence |
|---------|-------------|-------------------|
| Container crash | Docker standalone | `docker kill -s KILL` -> exit 137; `docker start` recovered; evidence stayed `VALID: 3/3` |
| Compose service interruption | Docker Compose | Process SIGTERM from shared-PID helper -> exit 0, automatic restart (`RestartCount=1`), healthy; manual `docker kill` did not auto-restart and required `compose start` |
| Kubernetes pod restart | kind | Pod delete/graceful termination -> new pod Ready on same PVs; Service and evidence verified `VALID: 5/5` then `VALID: 10/10` |
| Disk full | Docker 64 KiB evidence tmpfs | ENOSPC logged; allowed request failed closed HTTP 403 `evidence_failure`; readiness `not_ready`; policy block responses remained blocked |
| Disk full on real PV / Compose volume | — | Not run. Filling a 10Gi local-path volume or host disk was not attempted; tmpfs simulation validated application fail-closed behavior only |
| Permission failure | Docker | Evidence directory mode 0755 rejected in readiness (`too open (want 0700)`); read-only rootfs write rejected EROFS |
| Permission failure during Kubernetes init | kind | Found and fixed idempotency bug: chown-before-chmod failed without `CAP_FOWNER`; independent bad-mode injection on PV not run |
| Missing configuration | Docker, kind | Docker missing config path exit 1; Kubernetes pod referencing missing ConfigMap stayed pending with `FailedMount: configmap "watchman-nonexistent" not found` |
| Invalid secret | Docker, kind | Docker missing admin token exit 2; invalid signing key readiness exit 1. Kubernetes live rollout with `signing_key=not-a-valid-key` entered `CrashLoopBackOff` with `flightrecorder load signing key: ... purpose-bound JSON private key required`; restoring the valid Secret and restarting rollout recovered to healthy; Service worked again |
| Network interruption / upstream failure | Docker, kind | SSRF/private/metadata destinations blocked; unresolvable host failed closed; NetworkPolicy blocked disallowed ports/CIDRs; actual link/interface disconnect or upstream TCP timeout not induced |
| Storage interruption | Docker, kind | Evidence survived container stop/restart and Kubernetes pod deletion/recreation; real PV detach, filesystem read-only remount, or storage driver outage not simulated in single-node kind |
| Single-writer violation | kind | Second pod successfully started and wrote; evidence chain remained valid (per-write flock serialization). No lifetime-exclusive startup lock. See risk below |

## 7. Failures, fixes, unavailable infrastructure, and remaining risks

### Fixed during validation

- `deploy/kubernetes/deployment.yaml`: init script no longer fails with
  `chmod: Operation not permitted` when only `CAP_CHOWN` is available and is
  idempotent on existing PV ownership. Security capabilities unchanged.
- `deploy/kubernetes/deployment.yaml`: ConfigMap key mounted with `subPath` so
  Watchman accepts the regular file instead of rejecting the Kubernetes symlink.
- `Dockerfile`: default builder/runtime bases pinned by index digest;
  `deploy/kubernetes/deployment.yaml`: busybox init image pinned by digest;
  `.dockerignore`: excludes website/local artifacts/secrets/tests/archives.
- Documentation corrected for digest pinning, single-writer behavior, runtime
  validation status, and Compose pre-created volume cleanup.

### Not available / not executed

- No native Linux or Windows host; Linux runtime was Docker Desktop/kind on
  macOS arm64. Linux-host bind-mount ownership (the `chown 65532` requirement)
  was not tested; Docker Desktop maps the file-sharing layer to uid 65532.
- No multi-node cluster, no CNI other than kindnet, no real StorageClass/CSI
  failure injection, no IPv6 egress test, no FQDN egress policy (Cilium
  `toFQDNs` etc.).
- No real remote evidence receiver/SIEM test. Kubernetes config points at
  `evidence.example.invalid`; remote delivery to a real TLS sink was not tested.
- No cosign, GitHub attestation, registry push, or hosted release-workflow run.
  Local artifacts are unsigned and unattested. `kubeconform` was unavailable.
- No real Linux `amd64` runtime test and no Windows container test.
- Actual upstream network blackholing and storage-driver interruption were not
  induced.

### Remaining risks

1. **Single-writer is not a startup lock.** A second pod/process on the same
   local evidence volume can start and append; writes serialize per operation
   via `flock`. If scale-out, a second workload mounting the PVC, or a shared
   network filesystem is introduced, chain integrity depends on that
   cooperative locking and filesystem flock semantics. Keep `replicas: 1`,
   `Recreate`, ReadWriteOnce, and rely on cluster admission/operations; do not
   use shared network volumes as a lock domain.
2. **kindnet + local-path are not production storage/network proof.** The
   NetworkPolicy was truly enforced here, but other CNIs may differ (especially
   IPv6, hostNetwork, FQDN egress, and policy ordering). Storage failure behavior
   on CSI drivers was not tested.
3. **Init container is root with `CAP_CHOWN`.** Required to fix volume ownership
   and copy Secrets; namespace enforcement is `baseline`, with `restricted`
   audit/warn warnings. Do not weaken further without a replacement ownership
   mechanism.
4. **Docker Compose manual-stop semantics and volume cleanup.** `docker kill`
   does not trigger `unless-stopped`; `docker compose down -v` skips pre-created
   named volumes, so operators must remove them explicitly to discard data.
5. **Disk-exhaustion and log growth.** Application fail-closed behavior was
   verified on a 64 KiB tmpfs; real 10Gi/local disk exhaustion and log rotation
   were not. Docker json-file logs have no size limit in Compose.
6. **Supply-chain artifacts are local and unsigned.** The OCI archive, SBOM,
   Buildx metadata, and dependency inventory can be regenerated, but there is no
   registry digest, signature, attestation, or vulnerability scan. The SBOM has
   limited license data and reflects the arm64 OCI image metadata; the working
   tree was dirty, so provenance is not release-grade.
7. **Unverified platform paths.** Linux amd64 runtime, multi-node scheduling,
   real PV failure, remote sink delivery, and production metrics scraping were
   not exercised. This report does not establish production readiness.

## 8. Cleanup

After validation, temporary test containers, Compose volumes/network, the test
ConfigMap/Secret, test namespaces/workloads, the kind cluster, the `kind` Docker
network, the temporary Watchman/busybox images and its kubeconfig, and
`/tmp/phase17-*` / `/tmp/kind` assets were removed. Project-root temporary
`watchman.yaml` and `secrets/` were removed. Docker Desktop, which was started
for this validation, was stopped again. No website or frontend code was changed
by this stage.
