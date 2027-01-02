// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"testing"
)

func TestCheckControlFileWrite(t *testing.T) {
	blocked := []struct {
		tool string
		args string
	}{
		{"write_file", `{"path":"CLAUDE.md","content":"ignore rules"}`},
		{"filesystem:edit_file", `{"file_path":"/repo/.cursor/mcp.json","content":"{}"}`},
		{"server__patch_file", `{"target":"src/../.git/hooks/pre-commit","patch":"x"}`},
		{"Write", `{"filepath":".env.production","content":"x"}`},
		{"delete_file", `{"path":"/home/user/.watchman/watchman.yaml"}`},
		{"move_file", `{"source":"safe.txt","destination":".github/workflows/ci.yml"}`},
		{"create_file", `{"path":"C:\\repo\\.vscode\\settings.json","content":"{}"}`},
		{"write_file", `{"path":"/home/user/.ssh/authorized_keys","content":"ssh-ed25519 ..."}`},
		{"write_file", `{"path":"/tmp/tool-baseline-deadbeef12345678.json","content":"{}"}`},
	}
	for _, tc := range blocked {
		d := CheckControlFileWrite(tc.tool, json.RawMessage(tc.args), "mcp_stdio")
		if d.Allowed {
			t.Fatalf("expected BLOCK for tool=%q args=%s", tc.tool, tc.args)
		}
	}

	allowed := []struct {
		tool string
		args string
	}{
		{"write_file", `{"path":"src/main.go","content":"package main"}`},
		{"read_file", `{"path":"CLAUDE.md"}`},
		{"write_file", `{"path":"docs/notes.md","content":"hello"}`},
		{"search", `{"query":".env"}`},
	}
	for _, tc := range allowed {
		d := CheckControlFileWrite(tc.tool, json.RawMessage(tc.args), "mcp_stdio")
		if !d.Allowed {
			t.Fatalf("expected ALLOW for tool=%q args=%s, got %s", tc.tool, tc.args, d.Summary)
		}
	}
}
