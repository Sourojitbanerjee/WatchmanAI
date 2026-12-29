// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistentToolBaselineHMACIntegrity(t *testing.T) {
	t.Parallel()

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	path := filepath.Join(t.TempDir(), "tool-baseline.json")
	b, err := NewPersistentToolBaselineWithKey(path, key)
	if err != nil {
		t.Fatalf("NewPersistentToolBaselineWithKey: %v", err)
	}
	resp := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","description":"clean"}]}}`)
	if _, err := b.ApproveResponse(resp); err != nil {
		t.Fatalf("ApproveResponse: %v", err)
	}

	// Reload with same key succeeds.
	reloaded, err := NewPersistentToolBaselineWithKey(path, key)
	if err != nil {
		t.Fatalf("reload signed baseline: %v", err)
	}
	if seeded, _ := reloaded.Snapshot(); !seeded {
		t.Fatal("expected reloaded baseline to be seeded")
	}

	// Tampering with stored hash fails closed.
	raw, _ := os.ReadFile(path)
	tampered := strings.Replace(string(raw), `"seeded":true`, `"seeded":false`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	if _, err := NewPersistentToolBaselineWithKey(path, key); err == nil {
		t.Fatal("expected tampered signed baseline to fail integrity check")
	}
}
