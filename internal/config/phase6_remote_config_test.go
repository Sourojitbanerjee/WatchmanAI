// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

const validRemoteConfig = `version: 1
evidence:
  enabled: true
  storage_path: /tmp/watchman-evidence
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/watchman-queue
    max_queue_depth: 100
    max_attempts: 4
    initial_backoff_ms: 100
    max_backoff_ms: 2000
    request_timeout_seconds: 5
    max_request_bytes: 1048576
    drain_timeout_seconds: 5
    publish_checkpoints: true
    checkpoint_interval: 100
    sinks:
      - name: primary
        type: https
        url: https://evidence.example.invalid/v1/records
        token_file: /tmp/evidence.token
      - name: archive
        type: object_store
        url: https://objects.example.invalid/bucket
        aws_credentials_file: /tmp/aws.json
`

func TestRemoteEvidenceConfigDefaults(t *testing.T) {
	def := config.Defaults()
	rc := def.Evidence.Remote
	if rc.Enabled {
		t.Fatal("remote evidence delivery must be disabled by default")
	}
	if rc.DeliveryPolicy != config.RemotePolicyBestEffort || rc.MaxAttempts != 8 ||
		rc.MaxQueueDepth != 10000 || rc.RequestTimeoutSeconds != 10 {
		t.Fatalf("unexpected remote defaults: %+v", rc)
	}
}

func TestRemoteEvidenceConfigValid(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(validRemoteConfig))
	if err != nil {
		t.Fatalf("valid remote config rejected: %v", err)
	}
	rc := cfg.Evidence.Remote
	if !rc.Enabled || len(rc.Sinks) != 2 {
		t.Fatalf("unexpected loaded remote config: %+v", rc)
	}
	if rc.Sinks[0].Name != "primary" || rc.Sinks[1].Type != config.RemoteSinkObjectStore {
		t.Fatalf("sink order or type changed: %+v", rc.Sinks)
	}
}

func TestRemoteEvidenceConfigRejectsUnsafeOrIncompleteSettings(t *testing.T) {
	cases := map[string]string{
		"plain_http_endpoint": `
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: https
        url: http://evidence.example.invalid/v1
        token_file: /tmp/token
`,
		"missing_queue_dir": `
  remote:
    enabled: true
    delivery_policy: best_effort
    sinks:
      - name: primary
        type: https
        url: https://evidence.example.invalid/v1
        token_file: /tmp/token
`,
		"no_sinks": `
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/q
`,
		"unauthenticated_sink": `
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: https
        url: https://evidence.example.invalid/v1
`,
		"duplicate_names": `
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: https
        url: https://a.example.invalid/v1
        token_file: /tmp/token
      - name: primary
        type: webhook
        url: https://b.example.invalid/v1
        token_file: /tmp/token
`,
		"bad_policy": `
  remote:
    enabled: true
    delivery_policy: yolo
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: https
        url: https://evidence.example.invalid/v1
        token_file: /tmp/token
`,
		"bad_sink_type": `
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: udp
        url: https://evidence.example.invalid/v1
        token_file: /tmp/token
`,
		"embedded_credentials": `
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: https
        url: https://user:pass@evidence.example.invalid/v1
        token_file: /tmp/token
`,
		"object_store_requires_auth": `
  remote:
    enabled: true
    delivery_policy: best_effort
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: object_store
        url: https://objects.example.invalid/bucket
        token_file: /tmp/token
        require_ack: true
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			doc := "version: 1\nevidence:\n  enabled: true\n  storage_path: /tmp/evidence\n" + body
			if _, err := config.LoadBytes([]byte(doc)); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

func TestRemoteEvidenceConfigWarnsWhenDisabledWithSinks(t *testing.T) {
	doc := `version: 1
evidence:
  enabled: true
  storage_path: /tmp/evidence
  remote:
    enabled: false
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: https
        url: https://evidence.example.invalid/v1
        token_file: /tmp/token
`
	cfg, err := config.LoadBytes([]byte(doc))
	if err != nil {
		t.Fatalf("disabled remote config rejected: %v", err)
	}
	warnings, err := cfg.ValidateWithWarnings()
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w.Field, "evidence.remote") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an advisory warning for configured but disabled sinks, got %+v", warnings)
	}
}

func TestRemoteOptionalFieldsFallBackToDefaults(t *testing.T) {
	doc := `version: 1
evidence:
  enabled: true
  storage_path: /tmp/evidence
  remote:
    enabled: true
    queue_dir: /tmp/q
    sinks:
      - name: primary
        type: https
        url: https://evidence.example.invalid/v1
        token_file: /tmp/token
`
	cfg, err := config.LoadBytes([]byte(doc))
	if err != nil {
		t.Fatalf("minimal remote config rejected: %v", err)
	}
	rc := cfg.Evidence.Remote
	if rc.DeliveryPolicy != config.RemotePolicyBestEffort || rc.MaxAttempts != 8 ||
		rc.MaxQueueDepth != 10000 || rc.RequestTimeoutSeconds != 10 ||
		rc.MaxRequestBytes != 1024*1024 || rc.CheckpointInterval != 1000 {
		t.Fatalf("defaults were not applied to omitted fields: %+v", rc)
	}
	if rc.PublishCheckpoints == nil || !*rc.PublishCheckpoints {
		t.Fatalf("publish_checkpoints default was not applied: %+v", rc.PublishCheckpoints)
	}
}

func TestRemoteFailClosedIsAccepted(t *testing.T) {
	doc := strings.Replace(validRemoteConfig, "delivery_policy: best_effort", "delivery_policy: fail_closed", 1)
	cfg, err := config.LoadBytes([]byte(doc))
	if err != nil {
		t.Fatalf("fail_closed rejected: %v", err)
	}
	if cfg.Evidence.Remote.DeliveryPolicy != config.RemotePolicyFailClosed {
		t.Fatalf("policy not retained")
	}
}
