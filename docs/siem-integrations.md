# SIEM integrations

Watchman emits structured telemetry to four exporter types. All exporters share
one pipeline: redaction, bounded in-memory queue, per-exporter retry with
exponential backoff, dedupe of recently seen event IDs, and drop accounting.

## Common behavior

| Property | Behavior |
|----------|----------|
| Transport | HTTPS for HTTP exporters; UDP/TCP/TLS for syslog |
| TLS | Verified by default with the system roots or `ca_file`; verification cannot be disabled |
| Authentication | Bearer token from `token_file` (webhook, Elastic); Splunk HEC token (splunk) |
| Redirects | Followed only same-origin; a redirect that changes the method is refused |
| SSRF | Recipient hosts pass the same private-network/metadata guard as remote evidence delivery; loopback is allowed only for explicitly configured local receivers |
| Queue | `emit.queue_size` events per exporter (default 1024); full queue drops and counts |
| Retry | `emit.max_retries` attempts (default 3), exponential backoff with cap |
| Dedupe | Event IDs remembered for a bounded window; duplicates are counted and skipped |
| Shutdown | `Telemetry.Close` stops intake, drains the queue up to the caller's context deadline, then closes exporters |
| Secrets | Token values never appear in errors, logs, `telemetry status` output, or samples |

Backpressure: HTTP exporters return an error when the receiver answers non-2xx
or a malformed body. The event is retried and, if still failing, counted as
failed with `LastError` exposed through `Telemetry.Stats()`.

## Webhook

Generic JSON POST. The event is sent as the request body with
`Content-Type: application/json` and, when configured, `Authorization: Bearer`.

```yaml
emit:
  webhook:
    enabled: true
    url: https://siem.example.com/ingest/watchman
    token_file: /etc/watchman/hook.token   # optional
    ca_file: /etc/watchman/internal-ca.pem # optional private CA
```

## Syslog (RFC 5424)

Messages use PRI severity derived from the event level, version 1, the
configured tag as APP-NAME, and the sanitized JSON event as MSG. `network` is
`udp`, `tcp`, or `tls`. `tls: true` (or `network: tls`) enables verified TLS.

```yaml
emit:
  syslog:
    enabled: true
    network: tls
    address: syslog.example.com:6514
    tag: watchman
    ca_file: /etc/watchman/internal-ca.pem # optional
```

## Splunk HTTP Event Collector

POSTs the standard HEC envelope (`time`, `host`, `source`, `sourcetype`,
`index`, `event`) to the configured URL, typically
`https://<host>:8088/services/collector/event`, with
`Authorization: Splunk <token>`.

```yaml
emit:
  splunk:
    enabled: true
    url: https://splunk.example.com:8088/services/collector/event
    token_file: /etc/watchman/hec.token  # required
    index: watchman
    source: watchman
    sourcetype: watchman:telemetry
    ca_file: /etc/watchman/internal-ca.pem # optional
```

## Elastic (bulk API)

Sends NDJSON with a `create` action line carrying `_index` followed by the
event document. A bulk response with `"errors": true` is reported as a delivery
failure.

```yaml
emit:
  elastic:
    enabled: true
    url: https://elastic.example.com:9200/_bulk
    token_file: /etc/watchman/elastic.token # optional API key/bearer
    index: watchman-telemetry
    ca_file: /etc/watchman/internal-ca.pem  # optional
```

## Operational guidance

- Use `watchman telemetry status --json` to confirm bindings and exporter
  targets without contacting the network. Tokens are reported as
  `token_file`, never as values.
- Load-test against your receiver's ingest limits: the queue is deliberately
  small and bounded; sustained failure means dropped telemetry, never blocked
  enforcement.
- Telemetry never sits on the decision path in a way that can block
  `KILL_SWITCH` or `CONTAIN`. Enforcement and evidence stay functional when all
  exporters are down.
- Rotate tokens by replacing the file contents; Watchman reads the token at
  startup.

## Known limitations

- Protocol compatibility was tested against local HTTPS/UDP test servers that
  implement the documented request/response shapes. It has **not** been tested
  against live Splunk, Elastic, or a production syslog relay; validate in a
  staging environment before relying on it.
- Delivery is best-effort beyond the in-memory queue: no durable spool, no
  cross-restart retry, no exactly-once guarantee.
- `emit.otlp` is not implemented and is rejected by configuration validation.
