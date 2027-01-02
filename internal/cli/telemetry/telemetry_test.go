// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

func TestCmdInitialization(t *testing.T) {
	t.Parallel()

	cmd := Cmd()
	if cmd.Use != "telemetry" {
		t.Fatalf("Use = %q, want telemetry", cmd.Use)
	}
	sub, _, err := cmd.Find([]string{"status"})
	if err != nil || sub == nil || sub.Use != "status" {
		t.Fatalf("status subcommand not wired: sub=%v err=%v", sub, err)
	}
	if sub.Flags().Lookup("config") == nil || sub.Flags().Lookup("json") == nil {
		t.Fatal("expected --config and --json flags on telemetry status")
	}
}

func TestStatusDisabledTelemetryDefault(t *testing.T) {
	// Clear WATCHMAN_HOME to a fresh temp directory so local user configs never affect test output.
	t.Setenv("WATCHMAN_HOME", t.TempDir())

	var out bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"status", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("telemetry status --json: %v", err)
	}

	var got telemetryStatus
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode JSON status: %v\n%s", err, out.String())
	}
	if got.MetricsListen != "" {
		t.Fatalf("expected disabled metrics_listen, got %q", got.MetricsListen)
	}
	if !got.MetricsLoopbackOnly {
		t.Fatal("expected MetricsLoopbackOnly=true when metrics listener is disabled")
	}
	if got.MetricsAuthRequired {
		t.Fatal("expected MetricsAuthRequired=false when disabled")
	}
	if len(got.Exporters) != 5 {
		t.Fatalf("expected 5 exporter entries, got %d", len(got.Exporters))
	}
	for _, exp := range got.Exporters {
		if exp.Enabled {
			t.Fatalf("expected exporter %q disabled by default", exp.Name)
		}
		if exp.Auth != "none" {
			t.Fatalf("expected exporter %q auth=none, got %q", exp.Name, exp.Auth)
		}
	}

	out.Reset()
	textCmd := Cmd()
	textCmd.SetOut(&out)
	textCmd.SetErr(&bytes.Buffer{})
	textCmd.SetArgs([]string{"status"})
	if err := textCmd.Execute(); err != nil {
		t.Fatalf("telemetry status text: %v", err)
	}
	if !strings.Contains(out.String(), "Metrics endpoint: disabled") {
		t.Fatalf("expected disabled summary in text output, got:\n%s", out.String())
	}
}

func TestStatusConfiguredAndPrivacyMasking(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "secret-token")
	if err := os.WriteFile(tokenFile, []byte("super-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "watchman.yaml")
	cfgYAML := `version: 1
mode: balanced
enforce: true
metrics_listen: "[::1]:9090"
metrics_token_file: "` + filepath.ToSlash(tokenFile) + `"
emit:
  queue_size: 256
  max_retries: 2
  min_level: warn
  webhook:
    enabled: true
    url: "https://hooks.example.com/ingest?token=leaked-query#frag"
    token_file: "` + filepath.ToSlash(tokenFile) + `"
  splunk:
    enabled: true
    url: "https://splunk.example.com:8088/services/collector?key=secret"
    token_file: "` + filepath.ToSlash(tokenFile) + `"
  elastic:
    enabled: true
    url: "http://127.0.0.1:9200/_bulk?pretty=1"
  syslog:
    enabled: true
    network: tcp
    address: "127.0.0.1:5140"
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"status", "--config", cfgPath, "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("telemetry status --config: %v", err)
	}

	raw := out.String()
	for _, secret := range []string{"leaked-query", "#frag", "key=secret", "pretty=1", "super-secret-value", tokenFile} {
		if strings.Contains(raw, secret) {
			t.Fatalf("privacy violation: %q leaked in output:\n%s", secret, raw)
		}
	}

	var got telemetryStatus
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode JSON status: %v", err)
	}
	if !got.MetricsLoopbackOnly {
		t.Fatalf("expected [::1]:9090 classified as loopback-only")
	}
	if !got.MetricsAuthRequired {
		t.Fatalf("expected MetricsAuthRequired=true")
	}
	if got.QueueSize != 256 || got.MaxRetries != 2 || got.MinEmitLevel != "warn" {
		t.Fatalf("unexpected queue/retry/level: %+v", got)
	}
	byName := map[string]exporterStatus{}
	for _, e := range got.Exporters {
		byName[e.Name] = e
	}
	if !byName["webhook"].Enabled || byName["webhook"].Target != "https://hooks.example.com/ingest" || byName["webhook"].Auth != "token_file" {
		t.Fatalf("unexpected webhook status: %+v", byName["webhook"])
	}
	if !byName["splunk"].Enabled || byName["splunk"].Auth != "token_file" {
		t.Fatalf("unexpected splunk status: %+v", byName["splunk"])
	}
	if !byName["elastic"].Enabled || byName["elastic"].Auth != "none" {
		t.Fatalf("unexpected elastic status: %+v", byName["elastic"])
	}
	if !byName["syslog"].Enabled || byName["syslog"].Target != "127.0.0.1:5140" {
		t.Fatalf("unexpected syslog status: %+v", byName["syslog"])
	}
}

func TestStatusErrorHandling(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid yaml",
			yaml: "version: [not-valid",
		},
		{
			name: "otlp missing endpoint rejected",
			yaml: "version: 1\nmode: balanced\nenforce: true\nemit:\n  otlp:\n    enabled: true\n",
		},
		{
			name: "wildcard metrics without token",
			yaml: "version: 1\nmode: balanced\nenforce: true\nmetrics_listen: \":9090\"\n",
		},
		{
			name: "non-loopback metrics without allow_remote",
			yaml: "version: 1\nmode: balanced\nenforce: true\nmetrics_listen: \"0.0.0.0:9090\"\nmetrics_token_file: \"/tmp/tok\"\n",
		},
		{
			name: "empty port metrics listen",
			yaml: "version: 1\nmode: balanced\nenforce: true\nmetrics_listen: \"127.0.0.1:\"\n",
		},
	}

	dir := t.TempDir()
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := Cmd()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs([]string{"status", "--config", cfgPath})
			err := cmd.Execute()
			if err == nil {
				t.Fatalf("case %d (%s): expected error", i, tc.name)
			}
			var exitErr interface{ ExitCode() int }
			if errors.As(err, &exitErr) && exitErr.ExitCode() != cliutil.ExitConfig {
				t.Fatalf("expected ExitConfig (%d), got %d", cliutil.ExitConfig, exitErr.ExitCode())
			}
		})
	}

	// Missing file.
	cmd := Cmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"status", "--config", filepath.Join(dir, "does-not-exist.yaml")})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for missing config file")
	}

	// Unknown positional argument rejected.
	argCmd := Cmd()
	argCmd.SetOut(&bytes.Buffer{})
	argCmd.SetErr(&bytes.Buffer{})
	argCmd.SetArgs([]string{"status", "extra"})
	if err := argCmd.Execute(); err == nil {
		t.Fatal("expected error for unexpected positional argument")
	}
}

func TestIsLoopbackListenEdgeCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		addr string
		want bool
	}{
		{"", true},
		{":9090", false},
		{" :9090", false},
		{"[::1]:9090", true},
		{"[::ffff:127.0.0.1]:9090", true},
		{"127.0.0.1:9090", true},
		{"127.0.0.2:9090", true},
		{"localhost:9090", true},
		{"LOCALHOST:9090", true},
		{"0.0.0.0:9090", false},
		{"[::]:9090", false},
		{"10.0.0.1:9090", false},
		{"[fe80::1]:9090", false},
		{"[fe80::1%eth0]:9090", false},
		{"localhost.evil.com:9090", false},
		{"127.0.0.1.evil.com:9090", false},
		{"127.0.0.1", false},
		{"127.0.0.1:", false},
		{"127.0.0.1:abc", false},
		{"127.0.0.1:99999", false},
		{"bad:addr:9090", false},
		{"::1:9090", false},
	}

	for _, tc := range cases {
		if got := isLoopbackListen(tc.addr); got != tc.want {
			t.Errorf("isLoopbackListen(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}
