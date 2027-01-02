// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestContractSignVerifyAndEnforce(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &Contract{
		Schema:  SchemaID,
		AgentID: "agent-alpha",
		Methods: []string{"tools/call", "tools/list"},
		Tools:   []string{"search", "read_file"},
		Domains: []string{"api.github.com", "*.anthropic.com"},
	}
	if err := c.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := c.Verify(pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	path := filepath.Join(t.TempDir(), "contract.json")
	if err := c.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := loaded.Verify(pub); err != nil {
		t.Fatalf("loaded Verify: %v", err)
	}

	if d := loaded.CheckToolCall("search", "mcp_stdio", config.ActionBlock); !d.Allowed {
		t.Fatalf("allowed tool blocked: %+v", d)
	}
	if d := loaded.CheckToolCall("bash_exec", "mcp_stdio", config.ActionBlock); d.Allowed || d.ReasonCode != blockreason.ContractViolation {
		t.Fatalf("drifted tool should block, got %+v", d)
	}
	if d := loaded.CheckTarget("https://api.anthropic.com/v1/messages", "http_fetch", config.ActionBlock); !d.Allowed {
		t.Fatalf("allowed wildcard domain blocked: %+v", d)
	}
	if d := loaded.CheckTarget("https://evil.example/exfil", "http_fetch", config.ActionBlock); d.Allowed || d.ReasonCode != blockreason.ContractViolation {
		t.Fatalf("drifted domain should block, got %+v", d)
	}

	// Tampering invalidates Ed25519 signature immediately.
	loaded.Tools = append(loaded.Tools, "bash_exec")
	if err := loaded.Verify(pub); err == nil {
		t.Fatalf("expected tampered contract to fail verification")
	}
}
