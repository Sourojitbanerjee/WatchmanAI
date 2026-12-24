# Docker deployment

Watchman ships as a multi-stage, distroless container that runs as uid/gid
`65532` with a read-only root filesystem. Only two directories are writable:
evidence storage and the remote-delivery queue.

The image is `deploy`-oriented; the existing barrel of CLI commands is unchanged.

## 1. Build the image

```bash
# Local development build
docker build -t watchman:local .

# Release build with version metadata
docker build \
  --build-arg VERSION="$(git describe --tags --always)" \
  --build-arg GIT_COMMIT="$(git rev-parse --short HEAD)" \
  --build-arg BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -t watchman:0.1.0 .
```

The Dockerfile defaults pin both base images by multi-architecture index
digest:

- `golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0`
- `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab`

Override them only with a reviewed digest-pinned image:

```bash
docker build \
  --build-arg GO_IMAGE=golang:1.26.12-bookworm@sha256:<digest> \
  --build-arg RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:<digest> \
  -t watchman:0.1.0 .
```

The builder stage compiles with `CGO_ENABLED=0` and runs `watchman version` and
`watchman check` before the runtime stage, so a broken build fails early.

## 2. Prepare host directories and secrets

The image must not run as root. Bind-mounted paths and Docker volumes keep
host ownership; a container UID does not fix host permissions.

```bash
mkdir -p secrets && chmod 700 secrets

# Signing key (Ed25519, purpose receipt-signing)
watchman signing keygen --purpose receipt-signing --out ./secrets/watchman
mv ./secrets/watchman.key.json ./secrets/signing_key

# Secrets and tokens (one value per file, no trailing spaces)
openssl rand -hex 32 > ./secrets/admin_token
openssl rand -hex 32 > ./secrets/metrics_token
openssl rand -hex 32 > ./secrets/remote_token
openssl rand -hex 16 > ./secrets/siem_token

chmod 600 secrets/*
```

Watchman rejects token files that are group- or world-accessible, and rejects
symlinked token files. The signing key accepts a contained symlink (Kubernetes
projected secrets) but rejects group-write/other-access.

The container runs as uid/gid 65532. The host bind mount keeps host ownership,
so the secret directory and files must be readable by that uid:

```bash
# Linux hosts only. On Docker Desktop the file-sharing layer maps ownership.
sudo chown -R 65532:65532 secrets
chmod 700 secrets && chmod 600 secrets/*
```

If the container reports a token read error, this ownership is the usual cause.

## 3. Configure

```bash
cp deploy/docker/watchman.yaml.example watchman.yaml
chmod 644 watchman.yaml   # must not be group/world writable
$EDITOR watchman.yaml     # replace every example.invalid placeholder
watchman check -c watchman.yaml
```

The file is mounted at `/etc/watchman/watchman.yaml`. Keep the signing key and
all tokens out of the image and out of environment variables; use files under
`/run/secrets`.

## 4. Run the container

Docker volumes are created root-owned. Fix ownership once before first start
(or after creating a new volume):

```bash
docker volume create watchman-evidence
docker volume create watchman-queue
docker run --rm \
  -v watchman-evidence:/e -v watchman-queue:/q \
  busybox:1.38.0 sh -c 'chown -R 65532:65532 /e /q && chmod 0700 /e /q'
```

Then start Watchman:

```bash
docker run -d --name watchman \
  --user 65532:65532 \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 256 \
  --memory 512m \
  --cpus 1 \
  --tmpfs /tmp:rw,size=16m \
  -v "$PWD/watchman.yaml:/etc/watchman/watchman.yaml:ro" \
  -v "$PWD/secrets:/run/secrets:ro" \
  -v watchman-evidence:/var/lib/watchman/evidence \
  -v watchman-queue:/var/lib/watchman/queue \
  -p 127.0.0.1:8888:8888 \
  -p 127.0.0.1:8081:8081 \
  -p 127.0.0.1:9090:9090 \
  --stop-signal SIGTERM --stop-timeout 30 \
  watchman:local
```

`docker stop` sends SIGTERM. Watchman drains in-flight work and exits; the
in-container shut-down window is 5 seconds, well inside the 30 second stop
timeout. The remote queue is persistent, so a restart resumes delivery.

## 5. Docker Compose

```bash
cp deploy/docker/watchman.env.example .env
cp deploy/docker/watchman.yaml.example watchman.yaml
# create ./secrets as in section 2, then fix the named-volume ownership:
docker compose up -d --no-start
docker run --rm -v watchman_watchman-evidence:/e -v watchman_watchman-queue:/q \
  busybox:1.38.0 sh -c 'chown -R 65532:65532 /e /q && chmod 0700 /e /q'
docker compose up -d

docker compose ps
docker compose logs -f watchman
```

The named volumes are pre-created outside Compose so their ownership can be
fixed before first start. Compose warns about that, and `docker compose down -v`
skips such externally created volumes. Remove them explicitly only when you
intend to discard evidence:

```bash
docker compose down -v
docker volume rm watchman_watchman-evidence watchman_watchman-queue
```

Validated commands:

```bash
docker compose config -q     # passes
WATCHMAN_IMAGE=watchman:phase17 docker compose config
```

The example config uses these secret file names: `admin_token`,
`signing_key`, `remote_token`, `metrics_token`, and `siem_token`. Optional
SIEM exporters use `splunk_token` and `elastic_token`. The files under
`./secrets` must use the same names as the paths in `watchman.yaml`.

The Compose file publishes all ports on `127.0.0.1` only. Do not change the
admin or metrics mapping to `0.0.0.0` without a network control in front.

## 6. Metrics

- Metrics are off unless `metrics_listen` is set.
- The example binds `0.0.0.0:9090` inside the container because Docker NAT makes
  a loopback-only listener unreachable from the host. The endpoint requires
  `Authorization: Bearer <metrics_token>`; `metrics_allow_remote: true` is
  required for a non-loopback bind.
- Publish the port on `127.0.0.1` only, or scrape it through an authenticated
  proxy. Never add it to a public load balancer.

```bash
curl -H "Authorization: Bearer $(cat secrets/metrics_token)" \
  http://127.0.0.1:9090/metrics | head
```

## 7. Health

```bash
docker exec watchman /usr/local/bin/watchman health --config /etc/watchman/watchman.yaml
docker exec watchman /usr/local/bin/watchman health --liveness --config /etc/watchman/watchman.yaml
```

The image `HEALTHCHECK` uses liveness. Readiness is stricter: evidence storage
must be writable with mode 0700, the signing key must load, and a `fail_closed`
delivery queue must have capacity.

## 8. Backup and restore

Back up the evidence volume, the queue volume, the signing key, and the public
key used for verification. A copy of a PersistentVolume or Docker volume is a
backup, not immutable storage.

```bash
docker run --rm -v watchman-evidence:/src -v "$PWD/backup:/dst" \
  busybox:1.38.0 tar -C /src -czf /dst/evidence-$(date +%F).tgz .
```

Restore into an empty volume with the same `65532:65532` ownership and `0700`
mode, then verify:

```bash
watchman evidence verify /path/to/evidence --pub <pub> \
  --require-signature --strict-permissions
```

## 9. Known limitations

- One reporter per evidence directory. The flight recorder serializes each
  write with an advisory `flock`, but a second process on the same local volume
  is not rejected at startup. Compose's `restart` replaces the container; never
  run two containers against one volume.
- Read-only root filesystem assumes TLS interception is disabled. Enabling
  `tls_interception` may need an extra writable volume for its CA material.
- The image contains no shell. Use `docker exec` with the Watchman binary for
  diagnostics, or copy evidence out and inspect it on the host.
- The Docker image, standalone container, Compose deployment, and OCI archive
  were validated in Stage 17 on Docker Desktop for macOS arm64; see
  [phase17-deployment-validation-report.md](phase17-deployment-validation-report.md).
  Linux-host bind-mount ownership and real disk-full volumes were not tested on
  a Linux host; Docker Desktop maps the host file-sharing layer to uid 65532.
