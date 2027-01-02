// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mediation"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func TestInspectorAttachesSignedMCPMediationMeta(t *testing.T) {
	t.Parallel()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "receipt.key")
	if err := signing.SavePrivateKeyJSON(priv, signing.PurposeReceiptSigning, keyPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.MediationEnvelope = config.MediationEnvelopeConfig{
		Enabled:        true,
		Sign:           true,
		SigningKeyPath: keyPath,
	}
	ins, err := NewInspector(cfg, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ins.AgentID = "agent-mcp"
	st := session.NewStore(session.StoreOptions{MaxSessions: 4})
	sess, _ := st.GetOrCreate("s-med")

	d, out, _ := ins.InspectRequest(context.Background(), sess, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"hi"}}}`), "mcp_stdio")
	if !d.Allowed {
		t.Fatalf("expected allowed, got %+v", d)
	}
	var env struct {
		Params struct {
			Meta map[string]map[string]any `json:"_meta"`
		} `json:"params"`
	}
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatalf("decode rewritten MCP frame: %v", err)
	}
	entry := env.Params.Meta[mediation.MCPMetaKey]
	if entry == nil || entry["sig"] == "" || entry["actor"] != "agent-mcp" {
		t.Fatalf("missing signed %s metadata: %+v", mediation.MCPMetaKey, entry)
	}
}
