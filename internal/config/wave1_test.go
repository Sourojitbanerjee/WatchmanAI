// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestWave1StrictPortAndRemoteTLSValidation(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"", "+9090", "-1", "0080", "00", "65536", "abc", " 80"} {
		if isValidPort(bad) {
			t.Fatalf("expected isValidPort(%q) == false", bad)
		}
	}
	for _, good := range []string{"0", "80", "443", "8080", "65535"} {
		if !isValidPort(good) {
			t.Fatalf("expected isValidPort(%q) == true", good)
		}
	}

	// Non-loopback admin listener without TLS must fail validation by default.
	cfg := Defaults()
	cfg.KillSwitch.Listen = "0.0.0.0:9091"
	cfg.KillSwitch.APIToken = "secret-admin-token-123"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("expected non-loopback admin plaintext error, got %v", err)
	}

	// Non-loopback metrics listener without TLS must fail validation by default.
	cfg2 := Defaults()
	cfg2.MetricsListen = "0.0.0.0:9090"
	cfg2.MetricsTokenFile = "/tmp/metrics.tok"
	cfg2.MetricsAllowRemote = true
	if err := cfg2.Validate(); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("expected non-loopback metrics plaintext error, got %v", err)
	}

	// Principal validation rejects duplicate names and invalid roles.
	cfg3 := Defaults()
	cfg3.KillSwitch.Principals = []APIPrincipal{
		{Name: "alice", Role: RoleApprover, Token: "tok-a"},
		{Name: "alice", Role: RoleViewer, Token: "tok-b"},
	}
	if err := cfg3.Validate(); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("expected duplicate principal error, got %v", err)
	}
	cfg3.KillSwitch.Principals[1] = APIPrincipal{Name: "bob", Role: "superuser", Token: "tok-b"}
	if err := cfg3.Validate(); err == nil || !strings.Contains(err.Error(), "role") {
		t.Fatalf("expected invalid role error, got %v", err)
	}

	// Wave 2 (Option A): R-01 & R-02 defaults emit explicit advisory warnings.
	def := Defaults()
	def.ForwardProxy.Enabled = true
	warnings, err := def.ValidateWithWarnings()
	if err != nil {
		t.Fatalf("Defaults().ValidateWithWarnings: %v", err)
	}
	var gotR01, gotR02 bool
	for _, w := range warnings {
		if w.Field == "sandbox.network_mode" && strings.Contains(w.Message, "R-01:") {
			gotR01 = true
		}
		if w.Field == "tls_interception.enabled" && strings.Contains(w.Message, "R-02:") {
			gotR02 = true
		}
	}
	if !gotR01 || !gotR02 {
		t.Fatalf("expected R-01 and R-02 guardrail warnings, got %+v", warnings)
	}

	// Hardening warnings for legacy single-token admin, unsigned approval state, and unsigned tool baseline.
	hardCfg := Defaults()
	hardCfg.KillSwitch.Listen = "127.0.0.1:8081"
	hardCfg.KillSwitch.APIToken = "legacy-token-123"
	hardCfg.Approvals.StateFile = "/tmp/approvals.json"
	hardCfg.MCPToolScanning.PersistBaseline = true
	hWarnings, err := hardCfg.ValidateWithWarnings()
	if err != nil {
		t.Fatalf("hardCfg.ValidateWithWarnings: %v", err)
	}
	seen := map[string]bool{}
	for _, w := range hWarnings {
		seen[w.Field] = true
	}
	for _, want := range []string{"kill_switch.principals", "approvals.state_hmac_key_file", "mcp_tool_scanning.baseline_hmac_key_file"} {
		if !seen[want] {
			t.Fatalf("expected hardening warning for %q, got %+v", want, hWarnings)
		}
	}
}
