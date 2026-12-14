// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestPhase4EnforcementConfigDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	cfg, err := LoadBytes([]byte("version: 1\ncontainment:\n  enabled: true\napprovals:\n  enabled: true\n  state_file: state/approvals.json\nsandbox:\n  workspace: /tmp/ws\n  max_memory_mb: 512\n"))
	if err != nil {
		t.Fatalf("LoadBytes phase4 config: %v", err)
	}
	if cfg.Containment.DefaultDurationSeconds != 600 || cfg.Containment.MaxDurationSeconds != 86400 || cfg.Containment.MaxContained != 1000 {
		t.Fatalf("unexpected Containment defaults: %+v", cfg.Containment)
	}
	if cfg.Approvals.TTLSeconds != 300 || cfg.Approvals.MaxPending != 256 || cfg.Approvals.RequirePolicyMatch == nil || !*cfg.Approvals.RequirePolicyMatch {
		t.Fatalf("unexpected Approvals defaults: %+v", cfg.Approvals)
	}
	if cfg.Sandbox.MaxOpenFiles != 4096 || cfg.Sandbox.MaxFileSizeMB != 1024 || cfg.Sandbox.GracefulShutdownSeconds != 5 {
		t.Fatalf("unexpected Sandbox defaults: %+v", cfg.Sandbox)
	}
	if cfg.KillSwitch.CloseExisting == nil || !*cfg.KillSwitch.CloseExisting {
		t.Fatal("KillSwitch.CloseExisting must default to true")
	}

	// Operational StateFile and Sandbox.Workspace must NOT change CanonicalPolicyHash.
	cfg2, err := LoadBytes([]byte("version: 1\ncontainment:\n  enabled: true\napprovals:\n  enabled: true\n  state_file: other/path.json\nsandbox:\n  workspace: /var/tmp/other\n  max_memory_mb: 512\n"))
	if err != nil {
		t.Fatalf("LoadBytes phase4 second config: %v", err)
	}
	if cfg.CanonicalPolicyHash() != cfg2.CanonicalPolicyHash() {
		t.Fatal("operational state_file/workspace must not perturb CanonicalPolicyHash")
	}

	invalidCases := []struct {
		yaml string
		want string
	}{
		{"version: 1\ncontainment:\n  default_duration_seconds: 500\n  max_duration_seconds: 100\n", "must not exceed max_duration_seconds"},
		{"version: 1\ncontainment:\n  max_contained: -1\n", "max_contained must be positive"},
		{"version: 1\napprovals:\n  ttl_seconds: 999999\n", "approvals.ttl_seconds"},
		{"version: 1\napprovals:\n  max_pending: -5\n", "approvals.max_pending"},
		{"version: 1\nsandbox:\n  max_memory_mb: -1\n", "sandbox resource limits"},
	}
	for _, tc := range invalidCases {
		if _, err := LoadBytes([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected error containing %q for YAML %q, got %v", tc.want, tc.yaml, err)
		}
	}
}
