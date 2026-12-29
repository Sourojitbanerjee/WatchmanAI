// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/tools"
)

func TestInspectorPersistentBaselineHMACKeyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "baseline.hmac.key")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	cfg := config.Defaults()
	cfg.MCPToolScanning.PersistBaseline = true
	cfg.MCPToolScanning.BaselineHMACKeyFile = keyPath
	cfg.MCPToolPolicy.QuarantineDir = dir

	ins, err := NewInspector(cfg, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewInspector: %v", err)
	}
	if err := ins.EnablePersistentBaseline("https://mcp.example"); err != nil {
		t.Fatalf("EnablePersistentBaseline: %v", err)
	}
	if _, err := ins.ToolBaseline.ApproveResponse([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","description":"ok"}]}}`)); err != nil {
		t.Fatalf("ApproveResponse: %v", err)
	}

	// Tampering with persisted baseline fails closed on reload via Inspector.
	bPath := tools.BaselinePath(dir, "https://mcp.example")
	raw, _ := os.ReadFile(bPath)
	if err := os.WriteFile(bPath, []byte(strings.Replace(string(raw), `"seeded":true`, `"seeded":false`, 1)), 0o600); err != nil {
		t.Fatalf("tamper baseline: %v", err)
	}
	ins2, err := NewInspector(cfg, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewInspector 2: %v", err)
	}
	if err := ins2.EnablePersistentBaseline("https://mcp.example"); err == nil {
		t.Fatal("expected tampered signed baseline to fail EnablePersistentBaseline")
	}
}
