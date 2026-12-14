# Telemetry and metrics

Watchman exposes bounded-cardinality Prometheus metrics and emits structured
telemetry events to optional SIEM exporters. Telemetry is **observability
only**: it never changes an enforcement verdict and never replaces the local
evidence chain or audit log.

## Components

| Component | Package | Purpose |
|-----------|---------|---------|
| Metrics registry | `internal/telemetry/metrics.go` | Fixed metric families with bounded labels |
| Event model | `internal/telemetry/event.go` | Redacted JSON event, correlation IDs, level filtering |
| Exporters | `internal/telemetry/exporters.go` | Webhook, syslog, Splunk HEC, Elastic bulk |
| Runner | `internal/telemetry/runner.go` | Bounded queue, retry, dedupe, drop accounting |
| Builder | `internal/telemetry/telemetry.go`, `fromconfig.go` | Wiring from `emit.*` and `metrics_*` config |

When neither a metrics listener nor an exporter is configured, the engine runs
with telemetry disabled (a nil `*Telemetry`, all methods no-op).

## Metrics

Metrics are served at `GET http://<metrics_listen>/metrics` (plain text
exposition).

| Metric | Type | Labels |
|--------|------|--------|
| `watchman_decisions_total` | counter | `verdict`, `transport` |
| `watchman_blocks_total` | counter | `transport` |
| `watchman_warnings_total` | counter | `transport` |
| `watchman_approvals_total` | counter | `decision` |
| `watchman_containments_total` | counter | `tier` |
| `watchman_kill_switch_activations_total` | counter | `scope` |
| `watchman_inspection_duration_seconds` | histogram | `transport` |
| `watchman_evidence_records_total` | counter | `verdict` |
| `watchman_evidence_delivered_total` | counter | `sink`, `ack` |
| `watchman_evidence_delivery_failures_total` | counter | `sink` |
| `watchman_evidence_queue_dropped_total` | counter | `sink` |
| `watchman_evidence_queue_depth` | gauge | `sink` |
| `watchman_remote_sink_latency_seconds` | histogram | `sink` |
| `watchman_active_sessions` | gauge | – |
| `watchman_telemetry_exported_total` | counter | `exporter` |
| `watchman_telemetry_export_failures_total` | counter | `exporter` |
| `watchman_telemetry_dropped_total` | counter | `exporter` |
| `watchman_telemetry_queue_depth` | gauge | `exporter` |

### Cardinality controls

- Label names are allow-listed per metric. A metric registered with an
  unbounded label name (`url`, `session_id`, `agent_id`, `target`, `token`,
  `request_id`) is rejected at registration.
- Label **values** are restricted to fixed vocabularies where they are not
  operational data (verdicts, transport classes, stage names). Arbitrary
  transports collapse to `other`.
- Each family is capped at 512 series. Additional label combinations are
  counted in an `other` overflow series, so a hostile caller cannot grow
  process memory without bound. The overflow is visible via
  `Registry.Overflowed()`.

## Binding and authentication

- Default: metrics are disabled.
- Loopback binding (`127.0.0.1`, `::1`, `localhost`) is allowed without a token.
- A non-loopback `metrics_listen` is **rejected** unless both
  `metrics_token_file` and `metrics_allow_remote: true` are set. The listener
  requires `Authorization: Bearer <token>` on every request.
- Only a hashed token fingerprint is kept in memory; the raw token is compared
  in constant time and is never logged.

```yaml
metrics_listen: 127.0.0.1:9090
# Optional: protect the endpoint with a bearer token.
# metrics_token_file: /etc/watchman/metrics.token
# Required for non-loopback binding:
# metrics_allow_remote: true
```

## Structured events

Events are JSON objects with `timestamp`, `category`, `level`, `event`,
`correlation_id`, hashed `agent_ref`/`session_ref`, `target`, `message` and
`extra`. Categories: `system`, `decision`, `evidence`, `remote_delivery`,
`kill_switch`, `container`, `exporter`.

Redaction runs before any export: values pass through the shared log scrubber,
then a telemetry-specific scrub removes `Authorization` header values, URL
userinfo and bearer-style tokens. Hashed references are keyed SHA-256 truncations
so identities are correlatable within a deployment without exposing IDs.

`emit.min_level` (`debug`, `info`, `warn`, `error`) filters exported events.
The same `logging.level` value now filters the audit log: control-lifecycle
events (`killswitch_*`, `containment_*`, `approval_*`) are rated `warn`, kill
switch verdicts `error`, and ordinary decisions `info`.

## Known limitations

- Events are queued in memory only. A crash or `SIGKILL` can lose queued
  events; delivery is at-least-once per exporter with in-memory retry, not a
  durable spool.
- `emit.otlp` is recognized by the schema but **rejected** during validation
  because OpenTelemetry export is not implemented. Use one of the supported
  exporters instead.
- Metrics are process-local. They do not survive restart and are not aggregated
  across instances.
- Metric names and labels are stable API; treat changes as breaking.
