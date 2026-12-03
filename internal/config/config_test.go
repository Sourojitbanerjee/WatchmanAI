// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDefaultsValidAndHashes(t *testing.T) {
	t.Parallel()

	cfg := Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Defaults().Validate() failed: %v", err)
	}
	if cfg.Hash() != HashDefaults {
		t.Fatalf("Defaults().Hash() = %q, want %q", cfg.Hash(), HashDefaults)
	}
	if len(cfg.CanonicalPolicyHash()) != 64 {
		t.Fatalf("CanonicalPolicyHash len = %d, want 64", len(cfg.CanonicalPolicyHash()))
	}
	if !cfg.EnforceEnabled() {
		t.Fatal("Defaults().EnforceEnabled() must be true")
	}
	if cfg.ExplainBlocksEnabled() {
		t.Fatal("Defaults().ExplainBlocksEnabled() must be false")
	}
}

func TestStrictYAMLAndMultiDocRejected(t *testing.T) {
	t.Parallel()

	t.Run("unknown top-level field rejected", func(t *testing.T) {
		_, err := LoadBytes([]byte("version: 1\nunknown_field: true\n"))
		if err == nil {
			t.Fatal("expected unknown top-level field to fail")
		}
	})

	t.Run("unknown nested field rejected", func(t *testing.T) {
		_, err := LoadBytes([]byte("version: 1\nkill_switch:\n  sentinel_path: /tmp/x\n"))
		if err == nil {
			t.Fatal("expected unknown nested field sentinel_path to fail")
		}
	})

	t.Run("multi-document YAML rejected", func(t *testing.T) {
		_, err := LoadBytes([]byte("version: 1\nmode: strict\n---\nmode: permissive\n"))
		if err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
			t.Fatalf("expected multi-document error, got %v", err)
		}
	})

	t.Run("non-finite floats rejected", func(t *testing.T) {
		for _, val := range []string{".nan", ".inf", "-.inf"} {
			_, err := LoadBytes([]byte("version: 1\nfetch_proxy:\n  monitoring:\n    entropy_threshold: " + val + "\n"))
			if err == nil {
				t.Fatalf("expected non-finite float %s to fail", val)
			}
		}
	})
}

func TestSecurityBooleanDefaultsMatrix(t *testing.T) {
	t.Parallel()

	type state struct {
		enforce           bool
		dlpEnabled        bool
		dlpScanEnv        bool
		ssrfFailClosed    bool
		ssrfBlockMetadata bool
		sniVerification   bool
		flightRecorder    bool
		responseScanning  bool
		requestBodyScan   bool
		seedPhraseEnabled bool
	}

	extract := func(cfg *Config) state {
		return state{
			enforce:           cfg.EnforceEnabled(),
			dlpEnabled:        *cfg.DLP.Enabled,
			dlpScanEnv:        cfg.DLP.ScanEnv,
			ssrfFailClosed:    *cfg.SSRF.FailClosed,
			ssrfBlockMetadata: *cfg.SSRF.BlockMetadata,
			sniVerification:   *cfg.ForwardProxy.SNIVerification,
			flightRecorder:    cfg.FlightRecorder.Enabled,
			responseScanning:  cfg.ResponseScanning.Enabled,
			requestBodyScan:   cfg.RequestBodyScanning.Enabled,
			seedPhraseEnabled: *cfg.SeedPhraseDetection.Enabled,
		}
	}

	omittedCfg, err := LoadBytes([]byte("version: 1\n"))
	if err != nil {
		t.Fatalf("omitted load: %v", err)
	}
	omitted := extract(omittedCfg)
	if !omitted.enforce || !omitted.dlpEnabled || !omitted.dlpScanEnv ||
		!omitted.ssrfFailClosed || !omitted.ssrfBlockMetadata || !omitted.sniVerification ||
		!omitted.flightRecorder || !omitted.responseScanning || !omitted.requestBodyScan || !omitted.seedPhraseEnabled {
		t.Fatalf("omitted security booleans must default to true: %+v", omitted)
	}

	nullYAML := `version: 1
enforce: null
dlp:
  enabled:
  scan_env: null
ssrf:
  fail_closed: null
  block_metadata:
forward_proxy:
  sni_verification: null
flight_recorder:
  enabled: null
response_scanning:
  enabled:
request_body_scanning:
  enabled: null
seed_phrase_detection:
  enabled: null
`
	nullCfg, err := LoadBytes([]byte(nullYAML))
	if err != nil {
		t.Fatalf("null YAML load: %v", err)
	}
	nullState := extract(nullCfg)
	if nullState != omitted {
		t.Fatalf("YAML null/blank must behave identically to omitted: got %+v want %+v", nullState, omitted)
	}

	falseYAML := `version: 1
enforce: false
dlp:
  enabled: false
  scan_env: false
ssrf:
  fail_closed: false
  block_metadata: false
forward_proxy:
  sni_verification: false
flight_recorder:
  enabled: false
response_scanning:
  enabled: false
request_body_scanning:
  enabled: false
seed_phrase_detection:
  enabled: false
`
	falseCfg, err := LoadBytes([]byte(falseYAML))
	if err != nil {
		t.Fatalf("false YAML load: %v", err)
	}
	f := extract(falseCfg)
	if f.enforce || f.dlpEnabled || f.dlpScanEnv || f.ssrfFailClosed ||
		f.ssrfBlockMetadata || f.sniVerification || f.flightRecorder ||
		f.responseScanning || f.requestBodyScan || f.seedPhraseEnabled {
		t.Fatalf("explicit false must be respected: %+v", f)
	}

	trueYAML := strings.ReplaceAll(falseYAML, "false", "true")
	trueCfg, err := LoadBytes([]byte(trueYAML))
	if err != nil {
		t.Fatalf("true YAML load: %v", err)
	}
	if got := extract(trueCfg); got != omitted {
		t.Fatalf("explicit true mismatch: %+v", got)
	}
}

func TestModeAuditEnforcedWarning(t *testing.T) {
	t.Parallel()

	cfg, err := LoadBytes([]byte("version: 1\nmode: audit\n"))
	if err != nil {
		t.Fatalf("load audit default: %v", err)
	}
	warnings, err := cfg.ValidateWithWarnings()
	if err != nil {
		t.Fatalf("validate audit: %v", err)
	}
	found := false
	for _, w := range warnings {
		if w.Field == "mode" && strings.Contains(w.Message, "enforce is true") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected mode: audit + enforce: true warning, got %+v", warnings)
	}

	cfg2, err := LoadBytes([]byte("version: 1\nmode: audit\nenforce: false\n"))
	if err != nil {
		t.Fatalf("load audit enforce false: %v", err)
	}
	warnings2, err := cfg2.ValidateWithWarnings()
	if err != nil {
		t.Fatalf("validate audit enforce false: %v", err)
	}
	for _, w := range warnings2 {
		if w.Field == "mode" {
			t.Fatalf("unexpected mode warning when enforce: false: %+v", w)
		}
	}
}

func TestPathResolutionAndTraversalRejection(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "watchman.yaml")
	goodYAML := `version: 1
logging:
  output: file
  file: logs/audit.log
file_sentry:
  watch_paths:
    - workspace
`
	if err := os.WriteFile(cfgPath, []byte(goodYAML), 0o600); err != nil {
		t.Fatalf("write good yaml: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load good yaml: %v", err)
	}
	wantLog := filepath.Join(dir, "logs", "audit.log")
	if cfg.Logging.File != wantLog {
		t.Fatalf("Logging.File = %q, want %q", cfg.Logging.File, wantLog)
	}
	wantWatch := filepath.Join(dir, "workspace")
	if len(cfg.FileSentry.WatchPaths) != 1 || cfg.FileSentry.WatchPaths[0] != wantWatch {
		t.Fatalf("WatchPaths = %v, want [%q]", cfg.FileSentry.WatchPaths, wantWatch)
	}

	escapePath := filepath.Join(dir, "escape.yaml")
	escapeYAML := "version: 1\nfile_sentry:\n  watch_paths:\n    - ../outside\n"
	if err := os.WriteFile(escapePath, []byte(escapeYAML), 0o600); err != nil {
		t.Fatalf("write escape yaml: %v", err)
	}
	if _, err := Load(escapePath); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("expected path escape error, got %v", err)
	}
}

func TestRuntimeKillSwitchTokenResolution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission check test")
	}

	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "ks.token")
	if err := os.WriteFile(tokenFile, []byte("super-secret-token\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	cfgPath := filepath.Join(dir, "watchman.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\nkill_switch:\n  api_token_file: ks.token\n"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	cfg, err := LoadForRuntime(cfgPath)
	if err != nil {
		t.Fatalf("LoadForRuntime: %v", err)
	}
	if cfg.KillSwitchAPIToken() != "super-secret-token" {
		t.Fatalf("token = %q", cfg.KillSwitchAPIToken())
	}

	t.Setenv(EnvKillSwitchAPIToken, "env-override-token")
	cfgEnv, err := LoadForRuntime(cfgPath)
	if err != nil {
		t.Fatalf("LoadForRuntime env override: %v", err)
	}
	if cfgEnv.KillSwitchAPIToken() != "env-override-token" {
		t.Fatalf("env override token = %q", cfgEnv.KillSwitchAPIToken())
	}

	if err := os.Chmod(tokenFile, 0o644); err != nil {
		t.Fatalf("chmod token file: %v", err)
	}
	t.Setenv(EnvKillSwitchAPIToken, "")
	if _, err := LoadForRuntime(cfgPath); err == nil {
		t.Fatal("expected insecure 0644 token file to fail closed")
	}
}

func TestLoadRejectsFIFOAndReloadReturnsSourceHash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mkfifo test")
	}
	t.Parallel()

	dir := t.TempDir()
	fifo := filepath.Join(dir, "bad.yaml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := Load(fifo); err == nil {
		t.Fatal("expected FIFO config path to fail")
	}

	broken := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(broken, []byte("version: 99\n"), 0o600); err != nil {
		t.Fatalf("write broken: %v", err)
	}
	_, hash, err := LoadReload(broken)
	if err == nil {
		t.Fatal("expected version 99 to fail")
	}
	if len(hash) != 64 {
		t.Fatalf("expected 64-char source hash even on failed reload, got %q", hash)
	}
}

func TestCanonicalPolicyHashAndClone(t *testing.T) {
	t.Parallel()

	a, err := LoadBytes([]byte("# comment one\nversion: 1\nmode: balanced\nmetrics_listen: 127.0.0.1:9090\nlogging:\n  level: debug\n"))
	if err != nil {
		t.Fatalf("load a: %v", err)
	}
	b, err := LoadBytes([]byte("logging:\n  level: info\nfetch_proxy:\n  listen: 127.0.0.1:9999\nmode: balanced\nversion: 1\n"))
	if err != nil {
		t.Fatalf("load b: %v", err)
	}
	if a.CanonicalPolicyHash() != b.CanonicalPolicyHash() {
		t.Fatalf("canonical policy hash differed across plumbing/comment changes: %s vs %s", a.CanonicalPolicyHash(), b.CanonicalPolicyHash())
	}
	if a.Hash() == b.Hash() {
		t.Fatal("raw file hashes should differ")
	}

	c, err := LoadBytes([]byte("version: 1\nmode: strict\n"))
	if err != nil {
		t.Fatalf("load c: %v", err)
	}
	if a.CanonicalPolicyHash() == c.CanonicalPolicyHash() {
		t.Fatal("canonical policy hash must change when mode changes")
	}

	cloned := a.Clone()
	cloned.APIAllowlist = append(cloned.APIAllowlist, "extra.example")
	if len(cloned.APIAllowlist) == len(a.APIAllowlist) {
		t.Fatal("Clone() must isolate slices")
	}
}

func TestValidationRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		yaml string
	}{
		{"bad version", "version: 2\n"},
		{"bad mode", "version: 1\nmode: yolo\n"},
		{"bad cidr", "version: 1\ninternal:\n  - not-a-cidr\n"},
		{"broad wildcard", "version: 1\napi_allowlist:\n  - '*'\n"},
		{"scheme in host", "version: 1\napi_allowlist:\n  - https://api.vendor.example\n"},
		{"bad regex", "version: 1\ndlp:\n  patterns:\n    - name: bad\n      regex: '['\n      severity: high\n"},
		{"bad entropy", "version: 1\nfetch_proxy:\n  monitoring:\n    entropy_threshold: 9.5\n"},
		{"bad listen", "version: 1\nfetch_proxy:\n  listen: invalid-addr\n"},
		{"tls missing cert", "version: 1\ntls_interception:\n  enabled: true\n"},
		{"sandbox conflict", "version: 1\nsandbox:\n  strict: true\n  best_effort: true\n"},
		{"sandbox expiry invalid", "version: 1\nsandbox:\n  best_effort: true\n  best_effort_expiry: not-a-date\n"},
		{"sandbox expiry too far", "version: 1\nsandbox:\n  best_effort: true\n  best_effort_expiry: " + time.Now().Add(40*24*time.Hour).UTC().Format(time.RFC3339) + "\n"},
		{"logging file missing", "version: 1\nlogging:\n  output: file\n"},
		{"webhook bad url", "version: 1\nemit:\n  webhook:\n    enabled: true\n    url: ftp://bad.example\n"},
		{"mutually exclusive token", "version: 1\nkill_switch:\n  api_token: abc\n  api_token_file: token.txt\n"},
		{"bad trusted key hex", "version: 1\nrules:\n  trusted_keys:\n    - name: bad\n      public_key: nothex\n"},
		{"bad mcp tool policy action", "version: 1\nmcp_tool_policy:\n  default_action: explode\n"},
		{"short tool chain", "version: 1\ntool_chain_detection:\n  patterns:\n    - name: one\n      sequence: [read_file]\n"},
		{"bad syslog addr", "version: 1\nemit:\n  syslog:\n    enabled: true\n    address: badhost\n"},
		{"empty otlp endpoint", "version: 1\nemit:\n  otlp:\n    enabled: true\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := LoadBytes([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected %s to fail validation", tc.name)
			}
		})
	}
}

func TestLoadForInspectionAndAdvisoryWarnings(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "warn.yaml")
	yamlContent := `version: 1
mode: strict
api_allowlist:
  - discord.com
trusted_domains:
  - "*.example.com"
ssrf:
  allow_private_ips: true
dlp:
  enabled: false
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write warn yaml: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load warn yaml: %v", err)
	}
	warnings, err := cfg.ValidateWithWarnings()
	if err != nil {
		t.Fatalf("ValidateWithWarnings: %v", err)
	}
	if len(warnings) < 3 {
		t.Fatalf("expected warnings for allowlist exfil host, wildcard trusted_domain, and dlp.enabled=false, got %+v", warnings)
	}

	inspPath := filepath.Join(dir, "invalid-version.yaml")
	if err := os.WriteFile(inspPath, []byte("version: 99\n"), 0o600); err != nil {
		t.Fatalf("write insp yaml: %v", err)
	}
	if _, err := LoadForInspection(inspPath); err != nil {
		t.Fatalf("LoadForInspection skips validation, got err: %v", err)
	}
}
