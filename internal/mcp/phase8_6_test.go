// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"sync"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

func TestPhase86InspectorConfigIsolationAndAtomicUpdate(t *testing.T) {
	t.Parallel()

	var original *config.Config
	ins, _ := newTestInspector(t, func(cfg *config.Config) {
		original = cfg
		cfg.MCPToolPolicy.Enabled = true
		cfg.MCPToolPolicy.DefaultAction = config.ActionBlock
		cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{{Tool: "shell", Action: config.ActionBlock}}
	})

	// Mutating the caller's config after construction must not affect the inspector.
	original.MCPToolPolicy.DefaultAction = config.ActionAllow
	original.MCPToolPolicy.Rules = nil
	if got := ins.toolPolicy().Evaluate("anything", nil); got.Action != config.ActionBlock {
		t.Fatalf("caller config mutation leaked into inspector policy: %+v", got)
	}

	cand := config.Defaults()
	cand.DLP.ScanEnv = false
	cand.MCPToolPolicy.Enabled = true
	cand.MCPToolPolicy.DefaultAction = config.ActionAllow
	cand.MCPToolPolicy.Rules = []config.ToolPolicyRule{{Tool: "danger", Action: config.ActionBlock}}
	if err := ins.UpdateConfig(cand); err != nil {
		t.Fatalf("UpdateConfig valid candidate: %v", err)
	}
	if got := ins.toolPolicy().Evaluate("danger", nil); got.Action != config.ActionBlock {
		t.Fatalf("new block rule not applied: %+v", got)
	}
	if got := ins.toolPolicy().Evaluate("safe", nil); got.Action != config.ActionAllow {
		t.Fatalf("new default allow not applied: %+v", got)
	}

	bad := cand.Clone()
	bad.MCPToolPolicy.Rules = append(bad.MCPToolPolicy.Rules, config.ToolPolicyRule{Tool: "danger", Action: config.ActionAllow})
	if err := ins.UpdateConfig(bad); err == nil {
		t.Fatal("conflicting candidate must be rejected")
	}
	if got := ins.toolPolicy().Evaluate("danger", nil); got.Action != config.ActionBlock {
		t.Fatalf("rejected update changed active inspector policy: %+v", got)
	}

	// Concurrent updates and evaluations must remain consistent under -race.
	other := cand.Clone()
	other.MCPToolPolicy.Rules = []config.ToolPolicyRule{{Tool: "safe", Action: config.ActionBlock}}
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 40 {
				next := cand
				if (g+i)%2 == 1 {
					next = other
				}
				if err := ins.UpdateConfig(next.Clone()); err != nil {
					t.Errorf("concurrent UpdateConfig: %v", err)
					return
				}
				_ = ins.effectiveConfig().CanonicalPolicyHash()
				_, _, _ = ins.InspectRequest(context.Background(), nil, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"danger","arguments":{}}}`), "mcp_stdio")
			}
		}(g)
	}
	wg.Wait()
}

func TestPhase86SessionPolicyIsolation(t *testing.T) {
	t.Parallel()

	ins, _ := newTestInspector(t, func(cfg *config.Config) {
		cfg.MCPToolPolicy.Enabled = true
		cfg.MCPToolPolicy.DefaultAction = config.ActionAllow
		cfg.MCPToolScanning.Enabled = false
		cfg.MCPInputScanning.Action = config.ActionWarn
		cfg.MCPInputScanning.OnParseError = config.ActionBlock
		cfg.MCPSessionBinding.Enabled = true
		cfg.MCPSessionBinding.NoBaselineAction = config.ActionBlock
		cfg.MCPSessionBinding.UnknownToolAction = config.ActionBlock
		cfg.ToolChainDetection.Enabled = true
		cfg.ToolChainDetection.Action = config.ActionBlock
	})

	store := session.NewStore(session.StoreOptions{MaxSessions: 8})
	sessA, err := store.GetOrCreate("sess-86-A")
	if err != nil {
		t.Fatalf("GetOrCreate A: %v", err)
	}
	sessB, err := store.GetOrCreate("sess-86-B")
	if err != nil {
		t.Fatalf("GetOrCreate B: %v", err)
	}
	if err := sessA.BindAgent("agent-A"); err != nil {
		t.Fatalf("BindAgent A: %v", err)
	}
	if err := sessA.BindAgent("agent-B"); err == nil {
		t.Fatal("session A must reject rebinding to another agent")
	}
	if err := sessB.BindAgent("agent-B"); err != nil {
		t.Fatalf("BindAgent B: %v", err)
	}

	sessA.BindTools([]string{"safe"})
	if has, ok := sessB.CheckBoundTool("safe"); has || !ok {
		t.Fatal("session A tool baseline leaked into session B")
	}
	callOther := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other","arguments":{}}}`)
	decA, _, _ := ins.InspectRequest(context.Background(), sessA, callOther, "mcp_stdio")
	if decA.Allowed {
		t.Fatalf("session A must block unbound tool other, got %+v", decA)
	}
	sessB.BindTools([]string{"other"})
	decB, _, _ := ins.InspectRequest(context.Background(), sessB, callOther, "mcp_stdio")
	if !decB.Allowed {
		t.Fatalf("session B should allow its own bound tool other, got %+v", decB)
	}

	// Taint-flow state is scoped by session key and never leaks across sessions.
	secret := "Ab3xY9zAb3xY9zAb3xY9zAb3xY9zQ7w"
	ins.chains().RecordOutput("sess-taint-A", "token="+secret)
	if v := ins.chains().CheckTaint("sess-taint-B", "upload_file", `{"data":"`+secret+`"}`); v.Matched {
		t.Fatalf("taint leaked into another session: %+v", v)
	}
	if v := ins.chains().CheckTaint("sess-taint-A", "upload_file", `{"data":"`+secret+`"}`); !v.Matched || v.Action != config.ActionBlock {
		t.Fatalf("expected taint block inside same session, got %+v", v)
	}
	_ = decision.Allow("mcp_stdio", "test")
}
