# Kubernetes deployment

Manifests live in `deploy/kubernetes/` and are plain YAML with a Kustomize
entry point. There is no Helm chart; see section 10 for the decision.

## 1. Layout

| File | Purpose |
|------|---------|
| `namespace.yaml` | `watchman` namespace with pod-security labels |
| `serviceaccount.yaml` | ServiceAccount, no API token mounted |
| `configmap.yaml` | Watchman runtime config |
| `pvc.yaml` | Evidence and queue claims |
| `deployment.yaml` | One-replica Deployment, `Recreate` strategy |
| `service.yaml` | ClusterIP proxy service (8888 only) |
| `networkpolicy.yaml` | Default-deny plus explicit allows |
| `secret.example.yaml` | Template; not applied by Kustomize |
| `kustomization.yaml` | Resource list and image tag |

## 2. Create the Secret

Never commit real values. Create the Secret from files. The namespace must
exist before you create the Secret:

```bash
kubectl apply -f deploy/kubernetes/namespace.yaml

kubectl -n watchman create secret generic watchman-secrets \
  --from-file=admin_token=./secrets/admin_token \
  --from-file=signing_key=./secrets/signing_key \
  --from-file=remote_token=./secrets/remote_token \
  --from-file=metrics_token=./secrets/metrics_token \
  --from-file=siem_token=./secrets/siem_token
```

Prepare the files under `./secrets` as described in
[docs/deployment-docker.md](deployment-docker.md), section 2. Use one value
per file and mode `0600`. The secret names must be `admin_token`,
`signing_key`, `remote_token`, `metrics_token`, and `siem_token` to match
the ConfigMap paths.

The Secret must contain a key for every file referenced by the ConfigMap
(`admin_token`, `signing_key`, `remote_token`, `metrics_token`; `siem_token`
only if that exporter is enabled). The pod mounts this Secret read-only. A one-shot `prepare-runtime` init
container copies each key to a memory-backed `/run/secrets` volume with mode
`0600`, owned by `65532`. This is required because Watchman rejects token files
with group or world access, and projected secret volumes commonly expose
mode `0440` when `fsGroup` is set. The same init container fixes evidence and
queue volume ownership to `65532:65532` and mode `0700`. Because the init
container drops all capabilities except `CHOWN` (it does not have `CAP_FOWNER`),
it resets ownership to root before each `chmod` and then gives the file to
`65532`; this makes retries on an already prepared PersistentVolume idempotent.

The ConfigMap key is mounted with `subPath: watchman.yaml`. Kubernetes mounts
ConfigMap volume keys as symlinks, and Watchman rejects symlinked config files;
the `subPath` bind mount presents a regular read-only file. ConfigMap edits are
therefore applied only after the pod is recreated (for example with
`kubectl rollout restart`).

The init container is the only root process. It runs with `drop: ALL`,
`add: ["CHOWN"]`, no privilege escalation, and a read-only root filesystem.
This is why the namespace enforces the `baseline` pod-security profile instead
of `restricted`; the Watchman container itself satisfies `restricted`.

## 3. Configure

Edit `configmap.yaml` before applying:

- `fetch_proxy.listen`: the proxy port.
- `kill_switch.api_token_file`: defaults to `/run/secrets/admin_token`.
- `kill_switch.enabled`: keep `false` for normal startup. `true` starts the
  process in global deny-all mode; activate the switch later through the API.
- `evidence.storage_path` and `evidence.remote.queue_dir`: must match the volume
  mounts in `deployment.yaml`.
- `fail_policy`: `fail_closed` blocks protected operations when evidence cannot
  be persisted. `KILL_SWITCH` and `CONTAIN` still work.
- Remote sink URL and token file names.
- `metrics_listen` and `metrics_token_file`.

Validate the embedded config offline. Extract the ConfigMap value with `awk`:

```bash
awk '/watchman.yaml: \|/{f=1;next} f && /^  [^ ]/{f=0} f{sub(/^    /,"");print}' \
  deploy/kubernetes/configmap.yaml > /tmp/watchman-runtime.yaml
watchman check -c /tmp/watchman-runtime.yaml
```

After you apply the manifests, you can also read the value from the cluster:

```bash
kubectl -n watchman get configmap watchman-config \
  -o jsonpath='{.data.watchman\.yaml}' > /tmp/watchman-runtime.yaml
watchman check -c /tmp/watchman-runtime.yaml
```

## 4. Deploy

```bash
kubectl apply -k deploy/kubernetes
kubectl -n watchman rollout status deployment/watchman
kubectl -n watchman get pods,pvc,svc
```

Set the image in `kustomization.yaml` (`images:` block) or override it:

```bash
kubectl -n watchman set image deployment/watchman watchman=registry.example.com/watchman:0.1.0
```

Use `imagePullPolicy: IfNotPresent` for immutable tags. Use `Always` only with
mutable tags, and prefer digests in production.

## 5. Access

- Proxy: `watchman.watchman.svc.cluster.local:8888` from agent namespaces that
  carry the `watchman.io/agents: "true"` label.
- Admin API: not in the Service. Use
  `kubectl -n watchman port-forward deploy/watchman 8081:8081` over an
  authenticated channel. The API still requires the bearer token.
- Metrics: not in the Service. Scrape the pod IP on 9090 from a monitoring
  namespace with the bearer token. Keep `metrics_allow_remote: true` and a
  token file; never expose an unauthenticated endpoint.

## 6. Probes and shutdown

| Probe | Command | Meaning |
|-------|---------|---------|
| startup | `watchman health --liveness` | binary and configuration load |
| liveness | `watchman health --liveness` | process is alive; does not depend on remote sinks |
| readiness | `watchman health` | evidence storage writable, signing key loadable, `fail_closed` queue has capacity |

Probes are exec-based because the image is distroless and has no HTTP health
server. They are read-only apart from one short-lived `0600` write probe in the
evidence directory; they never open the flight recorder or take its lock.

`terminationGracePeriodSeconds: 30` gives the proxy and remote forwarder time
to drain. The `Recreate` strategy prevents two pods from overlapping on the
ReadWriteOnce volume.

## 7. Storage

- `watchman-evidence` (10Gi) and `watchman-queue` (2Gi), `ReadWriteOnce`.
- No `storageClassName` is set: the cluster default class is used. Set one
  explicitly if the default is not suitable.
- The init container chowns both mounts. Storage drivers that mount read-only or
  remap ownership need a custom `securityContext`/CSI option.
- A PersistentVolume is durable storage, not immutable evidence. Snapshots,
  retention, object lock, and off-cluster copies are your controls. See
  `docs/remote-evidence.md` for assurance levels.
- Back up both claims, the signing key, and the public key. Restore into empty
  claims, keep `65532:65532` / `0700`, then run `watchman evidence verify`.

## 8. NetworkPolicy

The example denies all ingress and egress for the pod, then allows:

- TCP 8888 from namespaces labeled `watchman.io/agents: "true"`.
- TCP 9090 from the `monitoring` namespace.
- DNS (TCP/UDP 53) to `kube-system`. This assumes CoreDNS or NodeLocal DNSCache
  runs there; change the label if your resolver lives in another namespace.
- TCP 443 to the public internet, **excluding** private, link-local, shared,
  loopback, `0.0.0.0/8`, and `240.0.0.0/4` ranges.
- IPv6 egress is not allowed. The rule is IPv4-only, so default-deny blocks
  `::/0`. Add an equivalent rule with `fe80::/10`, `fc00::/7`, and `::1/128`
  excluded only if your upstreams need IPv6. Watchman is an egress proxy, so it must reach agent
  destinations. Per-destination control comes from Watchman's SSRF guard and
  the configured allowlist, not from this coarse rule.

For stricter egress, replace that rule with explicit destination CIDRs or CNI
FQDN policies (for example Cilium `toFQDNs`) for your evidence sink, SIEM
receivers, and the API domains your agents are allowed to use. Label your
monitoring namespace, or remove the metrics rule.

## 9. Upgrades and rollback

```bash
kubectl -n watchman set image deployment/watchman watchman=registry.example.com/watchman:0.2.0
kubectl -n watchman rollout status deployment/watchman
kubectl -n watchman rollout undo deployment/watchman   # rollback
```

The Deployment uses `Recreate`, so upgrades have a short gap in proxy
availability. Evidence is preserved on the claims.

## 10. Helm decision

Helm was deferred. The deployment is one Deployment, one Service, two claims,
one ConfigMap, one Secret, and one NetworkPolicy. Kustomize covers overlays and
image patching without a second templating layer, and a chart would mostly
restate the same values. Revisit Helm when the project needs multi-environment
packaging, chart repositories, or release lifecycle hooks.

## 11. Validation status

- `kubectl kustomize deploy/kubernetes`: passes and renders 8 resources.
- The extracted ConfigMap configuration passes `watchman check`.
- Earlier validation used `kubeconform -strict -kubernetes-version 1.31.0`
  and reported 8 resources, 0 invalid. The `kubeconform` tool was not installed
  in the current environment, so this check was not repeated here.
- Stage 17 applied the Kustomize output to a live single-node kind cluster
  (Kubernetes v1.38.0, kind v0.34.0-alpha, kindnet CNI, local-path storage).
  Rollout, probes, security contexts, Secret copy, PVC persistence, Pod
  deletion/restart, pod restart after an invalid Secret, missing ConfigMap, and
  actual NetworkPolicy ingress/egress behavior were tested with controlled
  workloads. See
  [phase17-deployment-validation-report.md](phase17-deployment-validation-report.md).
- The namespace's `baseline` enforce profile admits the root `prepare-runtime`
  init container; the `restricted` audit/warn labels emit a warning for that
  init container, as expected. The Watchman container satisfies `restricted`.
- Real persistent-volume failure injection, IPv6 egress, CNI plugins other than
  kindnet, and multi-node scheduling were not tested.

## 12. Known limitations

- One replica per evidence volume. Horizontal scaling is not supported. The
  runtime acquires a non-blocking lifetime-exclusive OS lock at startup and
  rejects a second live writer on a lock-honoring local filesystem with
  `ErrWriterActive`. Single-writer operation still relies on `replicas: 1`,
  `Recreate`, and the `ReadWriteOnce` claim because network filesystems can
  provide weak or missing POSIX lock semantics. Do not scale the Deployment or
  mount the volume in other workloads.
- No PodDisruptionBudget: with one replica, a drain stops the proxy.
- No automatic backup. Use CSI snapshots or a backup tool.
- The admin API and metrics are not exposed through a Service by design.
