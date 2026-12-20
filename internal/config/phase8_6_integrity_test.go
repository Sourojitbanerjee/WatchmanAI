// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPhase86YAMLAmbiguityRejected(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"anchor":         "version: 1\nmode: &m strict\n",
		"alias":          "version: 1\nmode: &m strict\nlogging:\n  format: *m\n",
		"merge key":      "version: 1\ndefaults: &d\n  format: json\nlogging:\n  <<: *d\n",
		"duplicate key":  "version: 1\nmode: strict\nmode: permissive\n",
		"complex mapkey": "version: 1\n? [a, b]\n: c\n",
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := config.LoadBytes([]byte(payload))
			if err == nil {
				t.Fatalf("expected malformed/ambiguous YAML (%s) to be rejected", name)
			}
		})
	}
}

func TestPhase86PolicyRuleIntegrity(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"core DLP override":           "version: 1\ndlp:\n  patterns:\n    - name: AWS Access ID\n      regex: x\n",
		"core response override":      "version: 1\nresponse_scanning:\n  patterns:\n    - name: Prompt Injection\n      regex: x\n",
		"duplicate DLP names":         "version: 1\ndlp:\n  patterns:\n    - name: Custom\n      regex: x\n    - name: custom\n      regex: y\n",
		"duplicate response names":    "version: 1\nresponse_scanning:\n  patterns:\n    - name: Custom\n      regex: x\n    - name: custom\n      regex: y\n",
		"duplicate suppress":          "version: 1\nsuppress:\n  - rule: r\n    path: /x\n  - rule: r\n    path: /x\n",
		"duplicate chain names":       "version: 1\ntool_chain_detection:\n  patterns:\n    - name: chain\n      sequence: [a, b]\n      severity: high\n    - name: chain\n      sequence: [c, d]\n      severity: high\n",
		"duplicate request name":      "version: 1\nrequest_policy:\n  enabled: true\n  rules:\n    - name: r\n      action: block\n      route: {hosts: [example.com]}\n    - name: r\n      action: warn\n      route: {hosts: [other.com]}\n",
		"conflicting request matcher": "version: 1\nrequest_policy:\n  enabled: true\n  rules:\n    - name: r1\n      action: block\n      route: {hosts: [example.com], methods: [GET]}\n    - name: r2\n      action: allow\n      route: {methods: [get], hosts: [EXAMPLE.COM]}\n",
		"duplicate request matcher":   "version: 1\nrequest_policy:\n  enabled: true\n  rules:\n    - name: r1\n      action: block\n      route: {hosts: [example.com]}\n    - name: r2\n      action: block\n      route: {hosts: [example.com]}\n",
		"duplicate MCP rule":          "version: 1\nmcp_tool_policy:\n  enabled: true\n  default_action: block\n  rules:\n    - tool: shell\n      action: block\n    - tool: shell\n      action: block\n",
		"conflicting MCP rule":        "version: 1\nmcp_tool_policy:\n  enabled: true\n  default_action: block\n  rules:\n    - tool: shell\n      action: block\n    - tool: shell\n      action: allow\n",
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := config.LoadBytes([]byte(payload))
			if err == nil {
				t.Fatalf("expected contradictory/duplicate policy (%s) to be rejected", name)
			}
		})
	}
}

func TestPhase86StrictModeEnforceFalseRejected(t *testing.T) {
	t.Parallel()

	if _, err := config.LoadBytes([]byte("version: 1\nmode: strict\nenforce: false\n")); err == nil {
		t.Fatal("strict mode with enforce:false must be rejected")
	}
	if _, err := config.LoadBytes([]byte("version: 1\nmode: audit\nenforce: false\n")); err != nil {
		t.Fatalf("audit mode with enforce:false must remain valid: %v", err)
	}
}

func TestPhase86ConfigFileSecurity(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permission and symlink test")
	}

	dir := t.TempDir()
	valid := filepath.Join(dir, "watchman.yaml")
	if err := os.WriteFile(valid, []byte("version: 1\nmode: balanced\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := config.Load(valid); err != nil {
		t.Fatalf("secure config load failed: %v", err)
	}

	// Group-writable configuration must be rejected.
	if err := os.Chmod(valid, 0o620); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := config.Load(valid); err == nil || !strings.Contains(err.Error(), "writable by group or other") {
		t.Fatalf("expected group-writable config rejection, got %v", err)
	}
	if err := os.Chmod(valid, 0o600); err != nil {
		t.Fatalf("chmod restore: %v", err)
	}

	// Symlink configuration must be rejected even when the target is secure.
	link := filepath.Join(dir, "watchman-link.yaml")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := config.Load(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink config rejection, got %v", err)
	}
	if err := os.Chmod(link, 0o600); err == nil {
		// Chmod on a symlink may follow target on some systems; ignore.
	}

	// Directories are not configuration files.
	if _, err := config.Load(dir); err == nil {
		t.Fatal("directory must not load as configuration")
	}

	// Relative file_sentry watch paths escaping the config directory are rejected.
	escape := filepath.Join(dir, "escape.yaml")
	if err := os.WriteFile(escape, []byte("version: 1\nfile_sentry:\n  watch_paths: [../outside]\n"), 0o600); err != nil {
		t.Fatalf("write escape config: %v", err)
	}
	if _, err := config.Load(escape); err == nil || !strings.Contains(err.Error(), "escapes config directory") {
		t.Fatalf("expected watch_paths traversal rejection, got %v", err)
	}
}

func TestPhase86EnvironmentTokenOverrideIsolated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "watchman.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nmode: balanced\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvKillSwitchAPIToken, "")
	base, err := config.LoadForRuntime(path)
	if err != nil {
		t.Fatalf("LoadForRuntime base: %v", err)
	}
	t.Setenv(config.EnvKillSwitchAPIToken, "env-admin-token-secret")
	overridden, err := config.LoadForRuntime(path)
	if err != nil {
		t.Fatalf("LoadForRuntime env: %v", err)
	}
	if overridden.KillSwitchAPIToken() != "env-admin-token-secret" {
		t.Fatalf("env token override not resolved: %q", overridden.KillSwitchAPIToken())
	}
	if overridden.KillSwitch.APIToken != "" {
		t.Fatal("env token must not be copied into raw YAML config fields")
	}
	if overridden.CanonicalPolicyHash() != base.CanonicalPolicyHash() {
		t.Fatal("admin bearer token env override must not change policy semantics")
	}
}

func TestPhase86RawIntegrityRunsBeforeDefaults(t *testing.T) {
	t.Parallel()

	// Even with a mode/order that defaults would otherwise normalize, a core
	// pattern override cannot slip in as a custom default replacement.
	_, err := config.LoadBytes([]byte("version: 1\ndlp:\n  include_defaults: false\n  patterns:\n    - name: aws access id\n      regex: x\n"))
	if err == nil {
		t.Fatal("case-variant core DLP override must be rejected")
	}
}
