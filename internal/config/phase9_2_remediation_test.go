// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// TestPhase92DefaultEvidenceFailClosed is the regression test for F-04.
func TestPhase92DefaultEvidenceFailClosed(t *testing.T) {
	t.Parallel()

	if got := config.Defaults().EffectiveEvidence().FailPolicy; got != config.EvidenceFailClosed {
		t.Fatalf("default evidence fail_policy = %q, want %q", got, config.EvidenceFailClosed)
	}
	cfg, err := config.LoadBytes([]byte("version: 1\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if got := cfg.EffectiveEvidence().FailPolicy; got != config.EvidenceFailClosed {
		t.Fatalf("loaded default evidence fail_policy = %q, want %q", got, config.EvidenceFailClosed)
	}
}

// TestPhase92DefaultMCPInputAndToolScanningEnabled is the regression test for F-05.
func TestPhase92DefaultMCPInputAndToolScanningEnabled(t *testing.T) {
	t.Parallel()

	def := config.Defaults()
	if !def.MCPInputScanning.Enabled || !def.MCPToolScanning.Enabled {
		t.Fatalf("defaults must enable MCP input and tool scanning: input=%v tool=%v",
			def.MCPInputScanning.Enabled, def.MCPToolScanning.Enabled)
	}
	cfg, err := config.LoadBytes([]byte("version: 1\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if !cfg.MCPInputScanning.Enabled || !cfg.MCPToolScanning.Enabled {
		t.Fatalf("loaded defaults must enable MCP input and tool scanning: input=%v tool=%v",
			cfg.MCPInputScanning.Enabled, cfg.MCPToolScanning.Enabled)
	}
}

// TestPhase92NonLoopbackMediationListenerWarns is the regression test for F-06.
func TestPhase92NonLoopbackMediationListenerWarns(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		yaml  string
		field string
	}{
		{
			name:  "fetch listener",
			yaml:  "version: 1\nfetch_proxy:\n  listen: 0.0.0.0:8888\n",
			field: "fetch_proxy.listen",
		},
		{
			name:  "forward listener",
			yaml:  "version: 1\nforward_proxy:\n  enabled: true\n  listen: 0.0.0.0:8081\n",
			field: "forward_proxy.listen",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("LoadBytes: %v", err)
			}
			warnings, err := cfg.ValidateWithWarnings()
			if err != nil {
				t.Fatalf("ValidateWithWarnings: %v", err)
			}
			found := false
			for _, w := range warnings {
				if w.Field == tc.field {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected non-loopback warning for %s, got warnings=%+v", tc.field, warnings)
			}
		})
	}
}
