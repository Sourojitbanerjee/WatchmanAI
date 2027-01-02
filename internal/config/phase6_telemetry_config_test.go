// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestTelemetryConfigDefaults(t *testing.T) {
	def := config.Defaults()
	if def.Emit.QueueSize != 1024 || def.Emit.MaxRetries != 3 || def.Emit.MinLevel != config.DefaultLogLevel {
		t.Fatalf("unexpected emit defaults: %+v", def.Emit)
	}
	if def.MetricsListen != "" || def.MetricsTokenFile != "" || def.MetricsAllowRemote {
		t.Fatalf("metrics must be disabled by default: %+v", def)
	}
}

func TestTelemetryConfigValid(t *testing.T) {
	doc := `version: 1
metrics_listen: 127.0.0.1:9090
metrics_token_file: /etc/watchman/metrics.token
emit:
  queue_size: 512
  max_retries: 2
  min_level: warn
  webhook:
    enabled: true
    url: https://hooks.example.invalid/watchman
    token_file: /etc/watchman/hook.token
  syslog:
    enabled: true
    network: tls
    address: syslog.example.invalid:6514
    tag: watchman
  splunk:
    enabled: true
    url: https://splunk.example.invalid:8088/services/collector/event
    token_file: /etc/watchman/hec.token
    index: watchman
  elastic:
    enabled: true
    url: https://elastic.example.invalid:9200/_bulk
    token_file: /etc/watchman/elastic.token
    index: watchman-telemetry
  otlp:
    enabled: true
    endpoint: https://collector.example.invalid:4318/v1/logs
    token_file: /etc/watchman/otlp.token
    service_name: watchman-edge
`
	cfg, err := config.LoadBytes([]byte(doc))
	if err != nil {
		t.Fatalf("valid telemetry config rejected: %v", err)
	}
	if cfg.Emit.QueueSize != 512 || cfg.Emit.MaxRetries != 2 || cfg.Emit.MinLevel != "warn" {
		t.Fatalf("emit settings not loaded: %+v", cfg.Emit)
	}
	if cfg.MetricsListen != "127.0.0.1:9090" || cfg.MetricsTokenFile == "" {
		t.Fatalf("metrics settings not loaded: %+v", cfg)
	}
}

func TestTelemetryConfigRejectsUnsafeSettings(t *testing.T) {
	cases := map[string]string{
		"metrics_non_loopback_no_token": "version: 1\nmetrics_listen: 0.0.0.0:9090\n",
		"metrics_non_loopback_no_optin": "version: 1\nmetrics_listen: 0.0.0.0:9090\nmetrics_token_file: /tmp/t\n",
		"metrics_without_listen":        "version: 1\nmetrics_token_file: /tmp/t\n",
		"bad_min_level":                 "version: 1\nemit:\n  min_level: verbose\n",
		"bad_queue_size":                "version: 1\nemit:\n  queue_size: 200000\n",
		"bad_retries":                   "version: 1\nemit:\n  max_retries: 50\n",
		"otlp_invalid_scheme":           "version: 1\nemit:\n  otlp:\n    enabled: true\n    endpoint: ftp://collector.invalid/v1/logs\n",
		"otlp_embedded_creds":           "version: 1\nemit:\n  otlp:\n    enabled: true\n    endpoint: https://user:pass@collector.invalid/v1/logs\n",
		"splunk_without_token":          "version: 1\nemit:\n  splunk:\n    enabled: true\n    url: https://splunk.example.invalid/services/collector\n",
		"webhook_plain_http":            "version: 1\nemit:\n  webhook:\n    enabled: true\n    url: http://hooks.example.invalid/watchman\n",
		"splunk_plain_http":             "version: 1\nemit:\n  splunk:\n    enabled: true\n    url: http://splunk.example.invalid/services/collector\n    token_file: /tmp/t\n",
		"bad_syslog_network":            "version: 1\nemit:\n  syslog:\n    enabled: true\n    network: sctp\n    address: 127.0.0.1:514\n",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := config.LoadBytes([]byte(doc)); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

func TestLegacyEmitWebhookConfigStillLoads(t *testing.T) {
	doc := "version: 1\nemit:\n  webhook:\n    enabled: true\n    url: https://hooks.example.invalid/watchman\n"
	if _, err := config.LoadBytes([]byte(doc)); err != nil {
		t.Fatalf("legacy emit.webhook config rejected: %v", err)
	}
}
