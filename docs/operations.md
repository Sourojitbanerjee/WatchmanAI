# Operations

Operational guidance for a deployed Watchman instance. Configuration details
live in `docs/deployment-docker.md`, `docs/deployment-kubernetes.md`, and
`docs/container-security.md`.

## Health semantics

`watchman health` is an offline probe. It never contacts a remote sink and never
opens the flight recorder, so it never competes for the recorder lock.

| Invocation | Exit | Checks |
|------------|------|--------|
| `watchman health --liveness --json` | 0 live, 2 config invalid | Configuration parses and validates; does not open secret files |
| `watchman health --json` | 0 ready, 1 not ready, 2 config invalid | Configuration, evidence storage, signing key, remote queue, telemetry note |

Readiness checks:

- **evidence_storage**: directory exists, is a real directory, mode is 0700,
  and a short-lived `0600` write probe succeeds.
- **signing_key**: the configured Ed25519 receipt key loads for the
  `receipt-signing` purpose.
- **remote_delivery**: with `fail_closed`, the delivery queue must be readable
  and below `max_queue_depth`. With `best_effort`, state is informational.
- **telemetry**: reports `warn` when a metrics listener is configured, because
  scrape-side authentication cannot be proven from inside the process.

Liveness deliberately does not resolve runtime credentials, so rotating or
briefly remounting a secret does not restart a healthy process. Readiness does
resolve them and fails when a required token or key file is missing or unsafe.

A temporarily unreachable remote sink does not fail liveness, and does not fail
readiness under `best_effort`. Under `fail_closed`, a full or unreadable queue
fails readiness because protected operations cannot be persisted safely.

Probe output never prints tokens, key material, or absolute paths.

## Orchestration behaviour

- Liveness restarts a wedged process. It must not flap on remote outages.
- Readiness removes the pod from the proxy Service while evidence cannot be
  persisted under `fail_closed`. Restore storage; do not silence the probe.
- Emergency controls: `KILL_SWITCH` and `CONTAIN` are never blocked by evidence
  or telemetry failure. Trigger them through the authenticated admin API
  (`POST /api/v1/killswitch`, `POST /api/v1/containment/contain`; other
  endpoints are `/api/v1/killswitch/status`,
  `/api/v1/containment/release`, `/api/v1/approvals`, and
  `/api/v1/approvals/{id}`) or `SIGUSR1` for kill-switch toggle.

## Routine checks

```bash
watchman check -c /etc/watchman/watchman.yaml
watchman health --json
watchman evidence verify /var/lib/watchman/evidence --pub <pub> \
  --require-signature --strict-permissions
watchman evidence status --config /etc/watchman/watchman.yaml --pub <pub>
watchman evidence delivery-status --config /etc/watchman/watchman.yaml
watchman telemetry status --config /etc/watchman/watchman.yaml --json
```

`delivery-status` reports pending, delivered, failed, and `last_error` per sink.
A growing pending count means the remote endpoint is unavailable or slow; the
local evidence chain is unaffected.

## Backup

Back up:

1. `/var/lib/watchman/evidence` (hash-chained entries, receipts, checkpoints).
2. `/var/lib/watchman/queue` (pending remote deliveries).
3. The signing private key and the matching public key.
4. The runtime configuration (no secrets inside) and the Secret objects.

Stop the instance or use a filesystem snapshot for a consistent copy. Docker:
`tar` from a temporary helper container. Kubernetes: CSI VolumeSnapshot or your
backup tool. Test restore into a scratch instance and run `watchman evidence
verify` before you rely on it.

Remote evidence is an additional copy. It is independent only if the remote
operator controls it separately. Plain object storage is not immutable unless
object lock or retention is configured and verified.

## Restore

1. Create empty evidence and queue claims/volumes.
2. Restore files and set ownership `65532:65532`, directory mode `0700`, file
   mode `0600`.
3. Restore the signing key as a secret file with mode `0600`.
4. Start Watchman and confirm `watchman health` is ready.
5. Run `watchman evidence verify`. Do not edit or re-order evidence files by
   hand; the chain will fail and the recorder refuses to start.

## Upgrade and rollback

Docker Compose:

```bash
docker compose build
docker compose up -d
docker compose logs --tail=50 watchman
```

The default Compose service builds the local `watchman:local` image from this
checkout. It does not pull a published Watchman image because the release
workflow does not push to a registry. If you set `WATCHMAN_IMAGE` to a registry
image that your organization publishes, run `docker compose pull` instead of
`docker compose build`.

Kubernetes:

```bash
kubectl -n watchman set image deployment/watchman watchman=<registry>/watchman:<tag>
kubectl -n watchman rollout status deployment/watchman
kubectl -n watchman rollout undo deployment/watchman
```

Kubernetes uses `Recreate`, so expect a short gap in proxy availability.
Rollback keeps evidence and queue volumes; the binary must be able to read
evidence written by the newer version. Verify with `watchman evidence verify`
after a rollback.

## Secret rotation

1. Write the new token/key file (for example via `kubectl create secret` then a
   rolling replace, or by updating `./secrets` and restarting).
2. Restart Watchman. Tokens are read at startup; they are not hot-reloaded.
3. For signing keys, keep the old public key in `evidence.trusted_public_keys`
   while old receipts must still verify.

Never pass credentials through command-line flags: they are visible in process
listings.

## Troubleshooting

| Symptom | Likely cause | Action |
|---------|--------------|--------|
| Container exits at start, `unsafe evidence path or permissions` | Volume owned by root or mode 0755 | `chown 65532:65532` and `chmod 0700` the volume |
| `config ... writable by group or other` | Config file mode 0664/0666 | `chmod 0644` |
| Admin API returns 401 | Token file missing, empty, symlinked, or group-readable | Use a regular file, mode 0600, owned by 65532 |
| Readiness fails with `remote delivery queue is unreadable under fail_closed` | Queue volume missing or not writable | Check the queue mount and ownership |
| Readiness fails with `signing key is not usable` | Wrong key purpose, mode too open, or wrong file | Regenerate with `--purpose receipt-signing`, mode 0600 |
| `evidence verify` fails after restore | Files changed, truncated, or re-ordered | Restore from backup; do not hand-edit |
| Metrics scrape returns 401 | Missing bearer token | Send `Authorization: Bearer <metrics_token>` |
| Remote sink shows pending growth | Endpoint down, DNS/egress blocked | Check NetworkPolicy egress and `delivery-status` errors |

## Known operational limitations

- One writer per evidence directory; no horizontal scaling.
- Remote delivery is at-least-once with a persistent local spool; the remote
  receiver must deduplicate by record ID.
- Telemetry exporters use an in-memory queue; a crash can lose queued events
  that have not been delivered.
- Docker image build and Kubernetes runtime behaviour were not executed in the
  authoring environment. Run the build and a staging rollout before production.
