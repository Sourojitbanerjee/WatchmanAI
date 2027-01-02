// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverRedactsSecretsAndDetectsWrapping(t *testing.T) {
	dir := t.TempDir()
	secretVal := "SUPER_SECRET_SHOULD_NOT_LEAK_12345"
	cfg := `{
  "mcpServers": {
    "raw-fs": {"command": "npx", "args": ["-y", "fs-server"], "env": {"API_KEY": "` + secretVal + `"}},
    "safe-db": {"command": "watchman", "args": ["mcp", "proxy", "--", "db-mcp"]}
  }
}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := Scan(dir)
	var foundRaw, foundWrapped bool
	for _, s := range rep.Servers {
		if s.Source != filepath.Join(dir, ".mcp.json") {
			continue
		}
		if s.Name == "raw-fs" && !s.Wrapped {
			foundRaw = true
		}
		if s.Name == "safe-db" && s.Wrapped {
			foundWrapped = true
		}
		if strings.Contains(s.Name+s.Source+s.Client, secretVal) {
			t.Fatal("secret value leaked in discover report")
		}
	}
	if !foundRaw || !foundWrapped {
		t.Fatalf("unexpected discover results: %+v", rep.Servers)
	}
}
