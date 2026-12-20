// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPhase86ToolPolicyInvalidActionsFailClosed(t *testing.T) {
	t.Parallel()

	if _, err := New(config.MCPToolPolicy{Enabled: true, DefaultAction: ""}); err == nil {
		t.Fatal("empty default_action must be rejected")
	}
	if _, err := New(config.MCPToolPolicy{Enabled: true, DefaultAction: config.ActionAllow, Rules: []config.ToolPolicyRule{{Action: config.ActionBlock}}}); err == nil {
		t.Fatal("missing rule tool must be rejected")
	}
	if _, err := New(config.MCPToolPolicy{
		Enabled:       true,
		DefaultAction: config.ActionAllow,
		Rules:         []config.ToolPolicyRule{{Tool: "shell", Action: "bogus"}},
	}); err == nil {
		t.Fatal("unknown rule action must be rejected")
	}

	// Programmatically constructed configs with empty/unknown default fail closed.
	c := &Config{Enabled: true}
	if v := c.Evaluate("shell", json.RawMessage(`{"cmd":"id"}`)); v.Action != config.ActionBlock {
		t.Fatalf("empty default action must fail closed to block, got %+v", v)
	}
	if v := (Verdict{Action: ""}).Decision("mcp_stdio"); v.Allowed || v.Verdict != "BLOCK" {
		t.Fatalf("empty verdict action must fail closed, got %+v", v)
	}
	if v := (Verdict{Action: "bogus"}).Decision("mcp_stdio"); v.Allowed {
		t.Fatalf("unknown verdict action must fail closed, got %+v", v)
	}
}

func TestPhase86ToolPolicyEvaluationDeterministic(t *testing.T) {
	t.Parallel()

	pol, err := New(config.MCPToolPolicy{
		Enabled:       true,
		DefaultAction: config.ActionAllow,
		Rules: []config.ToolPolicyRule{
			{Tool: `^upload$`, ArgKey: `^data$`, Action: config.ActionBlock, Reason: "block data upload"},
			{Tool: `^upload$`, ArgKey: `^meta$`, Action: config.ActionWarn},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	args := json.RawMessage(`{"meta":"x","data":"payload","other":"y"}`)
	first := pol.Evaluate("upload", args)
	if first.Action != config.ActionBlock {
		t.Fatalf("expected block match, got %+v", first)
	}
	for i := range 50 {
		got := pol.Evaluate("upload", args)
		if got.Action != first.Action || got.Rule != first.Rule || got.Field != first.Field {
			t.Fatalf("iteration %d changed policy result: %+v vs %+v", i, got, first)
		}
	}
}
