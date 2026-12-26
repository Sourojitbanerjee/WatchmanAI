# Container security model

This page states the runtime security model for the Watchman container, why each
permission exists, and the accepted limitations. It describes what the manifests
and the image actually configure, not an aspirational checklist.

## Identity and privilege

| Control | Setting | Reason |
|---------|---------|--------|
| User | `65532:65532` (distroless `nonroot`) | No root process in the Watchman container |
| Privilege escalation | `allowPrivilegeEscalation: false`, `no-new-privileges` | Blocks setuid transitions |
| Capabilities | `drop: ALL` | Watchman needs no capabilities |
| Seccomp | Docker default profile; Kubernetes `RuntimeDefault` | Restricts the syscall surface without a custom profile |
| Host namespaces | none | No host PID, IPC, or network namespace |
| Docker socket | not mounted | The container cannot control the host runtime |
| Host filesystem | no host paths; only config, secrets, evidence, queue | Limits blast radius |
| Root filesystem | read-only | No persistence outside declared volumes |
| Init container | `busybox:1.38.0`, uid 0, `drop: ALL`, `add: [CHOWN]` only, read-only rootfs | Fix volume ownership and copy secrets with mode 0600 |

The init container is a deliberate exception in Kubernetes. Watchman rejects
token files with group or world access, and projected Secret volumes commonly
use mode 0440. Copying the keys to a memory-backed emptyDir with `0600`, owned by
65532, keeps the token rules strict. The container has one short-lived process
and no network or host access. Kubernetes' `restricted` profile forbids any root
container, so the namespace enforces `baseline` and the Watchman container still
meets `restricted`.

## Filesystem layout

| Path | Type | Access | Contents |
|------|------|--------|----------|
| `/usr/local/bin/watchman` | image | read-only | Static binary |
| `/etc/watchman/watchman.yaml` | bind mount / ConfigMap | read-only | Runtime configuration |
| `/run/secrets/*` | bind mount / memory emptyDir | read-only in Watchman | Admin token, signing key, remote and SIEM tokens |
| `/var/lib/watchman/evidence` | volume | read-write, 0700 | Hash-chained flight recorder |
| `/var/lib/watchman/queue` | volume | read-write, 0700 | Remote delivery spool |
| `/tmp` | tmpfs/emptyDir, 16 MiB | read-write | Scratch space only |
| everything else | image | read-only | No application writes |

Permissions are enforced by Watchman itself: evidence directories must be 0700,
evidence files 0600, token files must not be readable or writable by group or
other, and evidence/token paths must not be unsafe symlinks. Container UID
mapping does not change host ownership, so volumes are fixed to
`65532:65532` / `0700` before start.

## Network exposure

| Port | Default exposure | Protection |
|------|------------------|------------|
| 8888 proxy | loopback in Compose; ClusterIP in Kubernetes | NetworkPolicy / bind address |
| 8081 admin | loopback in Compose; port-forward in Kubernetes | Bearer token required by the runtime |
| 9090 metrics | loopback in Compose; pod IP scrape in Kubernetes | Bearer token, `metrics_allow_remote` opt-in, NetworkPolicy |

No service type `LoadBalancer`, no `NodePort`, no host networking. Metrics are
never exposed without a token when bound off loopback.

## Evidence and single-writer rule

The flight recorder acquires a non-blocking exclusive OS lock on
`recorder.lock` at `Open` and holds it for the full writer lifetime until
`Close` or process exit. A second live cooperating process on the same local
evidence directory fails at startup with `ErrWriterActive`; the OS kernel
releases the lock after a crash, and the diagnostic `recorder.lease` file is
never trusted for ownership and is replaced by the next writer. The deployment
still keeps one writer as the primary control. Consequences:

- Compose: `restart` may replace the container, never run two with the same
  volume.
- Kubernetes: `replicas: 1`, `ReadWriteOnce` claims, `Recreate` strategy.
- Do not use `ReadWriteMany` volumes to scale out. Advisory file locks do not
  provide distributed coordination on shared network filesystems; a second
  writer on a network filesystem may fail or be unsafe if the driver does not
  honor POSIX locks.
- A second pod mounted on the same local volume with a lock-honoring filesystem
  is rejected at startup with `ErrWriterActive`, but `replicas: 1`, `Recreate`,
  and `ReadWriteOnce` remain required.

A PersistentVolume or Docker volume is durable storage. It is not immutable
evidence storage unless you separately configure snapshots, object lock, or
immutable backups.

## Image supply chain

- Builder `golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0`,
  runtime
  `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab`,
  both pinned by multi-architecture index digest in the Dockerfile defaults.
  Kubernetes init container `busybox:1.38.0` is pinned by digest in
  `deploy/kubernetes/deployment.yaml`.
- Override base images only with reviewed digest-pinned references.
- The build stage runs `go build -trimpath`, `watchman version`, and
  `watchman check` so a broken or misconfigured binary fails the build.
- `.dockerignore` excludes `.git`, tests artifacts, local configs, `secrets/`,
  keys, and local evidence.
- The runtime stage adds only the binary. No shell, package manager, or build
  tools.
- Rebuild regularly to pick up base-image CVE fixes; the Go module set is small
  (`cobra`, `gobwas/ws`, `x/net`, `x/text`, `yaml.v3`).

## Review results

| Area | Result |
|------|--------|
| Privilege escalation | No path: non-root, no setuid, caps dropped |
| Writable filesystem | Only two volumes plus a 16 MiB tmpfs |
| Secret leakage | No secrets in image, Compose YAML, manifests, or docs; tokens are files |
| Docker socket / host mounts | Not used |
| Capabilities | None in the Watchman container; `CHOWN` only in the init container |
| UID/GID mismatch | Documented; volumes must be prepared as 65532:65532 / 0700 |
| Metrics/admin exposure | Loopback or NetworkPolicy plus authentication |
| Kubernetes RBAC | ServiceAccount with no token and no bindings |
| NetworkPolicy | Default deny; allows are proxy ingress, metrics scrape, DNS, and HTTPS egress that excludes private and link-local ranges |
| Probes | Exec, read-only, do not steal the recorder lock |
| Shutdown | SIGTERM, 30 s grace, persistent queue resumes delivery |
| Multi-replica storage | Manifests enforce one replica, `Recreate`, and `ReadWriteOnce`; runtime rejects a second live writer at startup with a non-blocking lifetime OS lock (`ErrWriterActive`). Advisory locks do not coordinate network filesystems |

## Accepted limitations

1. The init container runs as root with `CAP_CHOWN`. This is the minimum needed
   to fix volume ownership and copy secrets; the namespace profile is `baseline`
   for this reason.
2. No custom seccomp profile is shipped. The runtime default profile is used;
   a narrower profile needs validation against Go runtime and TLS behaviour.
3. Docker and Kubernetes configs publish the proxy on loopback/ClusterIP only.
   Any wider exposure is the operator's decision and must sit behind an
   authenticated boundary.
4. TLS interception is not configured for the container. Enabling it needs a
   writable location for CA material and is out of scope for this stage.
5. Runtime validation was executed in Stage 17 on Docker Desktop (macOS
   arm64) and a single-node kind cluster with kindnet. See
   [phase17-deployment-validation-report.md](phase17-deployment-validation-report.md).
   Multi-node clusters, other CNI plugins, Linux-host bind-mount ownership, and
   failure injection on real persistent volumes remain separate operator checks.
6. The runtime enforces lifetime-exclusive single writer ownership on lock-honoring
   local filesystems, but `replicas: 1`, `Recreate`, and `ReadWriteOnce` remain
   required because advisory locks do not provide distributed coordination on
   shared network filesystems.
