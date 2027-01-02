// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

// fileWriteToolNames matches recognized file-mutation MCP tools (case-insensitive,
// separator-normalized). Shell execution tools are intentionally outside this
// layer and must be governed by mcp_tool_policy rules and OS containment.
var fileWriteToolNames = map[string]struct{}{
	"write":            {},
	"writefile":        {},
	"edit":             {},
	"editfile":         {},
	"multiedit":        {},
	"createfile":       {},
	"modifyfile":       {},
	"patchfile":        {},
	"applypatch":       {},
	"updatefile":       {},
	"replacefile":      {},
	"strreplace":       {},
	"strreplaceeditor": {},
	"appendfile":       {},
	"deletefile":       {},
	"removefile":       {},
	"movefile":         {},
	"renamefile":       {},
	"copyfile":         {},
	"filesystemwrite":  {},
	"fswrite":          {},
	"putfile":          {},
	"savefile":         {},
}

var pathArgKeys = map[string]struct{}{
	"path":         {},
	"filepath":     {},
	"target":       {},
	"targetpath":   {},
	"targetfile":   {},
	"destination":  {},
	"dest":         {},
	"destpath":     {},
	"dst":          {},
	"file":         {},
	"filename":     {},
	"newpath":      {},
	"oldpath":      {},
	"absolutepath": {},
}

var protectedBasenames = map[string]string{
	"claude.md":               "agent instruction file",
	"claude.local.md":         "agent instruction file",
	"agents.md":               "agent instruction file",
	"gemini.md":               "agent instruction file",
	"skill.md":                "agent skill definition",
	"soul.md":                 "agent instruction file",
	".cursorrules":            "IDE agent rule file",
	".clinerules":             "IDE agent rule file",
	".windsurfrules":          "IDE agent rule file",
	".roorules":               "IDE agent rule file",
	".mcp.json":               "MCP server configuration",
	"mcp_config.json":         "MCP server configuration",
	"watchman.yaml":           "Watchman policy configuration",
	"watchman.yml":            "Watchman policy configuration",
	".gitleaks.toml":          "secret scanning configuration",
	".env":                    "environment secrets file",
	"copilot-instructions.md": "IDE agent instruction file",
	"authorized_keys":         "SSH authorization file",
}

var protectedDirSegments = []struct {
	prefix string
	label  string
}{
	{"/.git/hooks/", "Git hook script"},
	{"/.git/config", "Git repository config"},
	{"/.github/workflows/", "CI workflow definition"},
	{"/.claude/settings", "Claude Code settings"},
	{"/.claude/hooks/", "Claude Code hook script"},
	{"/.cursor/mcp.json", "Cursor MCP configuration"},
	{"/.vscode/mcp.json", "VS Code MCP configuration"},
	{"/.vscode/settings.json", "VS Code settings"},
	{"/.windsurf/mcp_config.json", "Windsurf MCP configuration"},
	{"/.watchman/", "Watchman runtime state"},
	{"/.ssh/", "SSH directory"},
	{"/.aws/credentials", "AWS credentials file"},
}

// CheckControlFileWrite blocks recognized file-mutation MCP tool calls whose
// path arguments target agent control files, MCP/IDE settings, Git hooks, CI
// workflows, Watchman config/state, or credential files.
//
// Scope limit: shell/command execution tools are not inspected by this rule;
// pair with mcp_tool_policy rules and OS sandbox containment.
func CheckControlFileWrite(toolName string, rawArgs json.RawMessage, transport string) decision.Decision {
	if !isFileWriteTool(toolName) || len(rawArgs) == 0 {
		return decision.Allow(transport, "control_file_guard")
	}
	leaves, err := extractLeaves(rawArgs)
	if err != nil {
		return decision.Allow(transport, "control_file_guard")
	}

	for _, leaf := range leaves {
		normKey := collapseIdent(leaf.key)
		if _, ok := pathArgKeys[normKey]; !ok {
			continue
		}
		candidates := append([]string{leaf.raw}, leaf.variants...)
		for _, cand := range candidates {
			if reason, hit := MatchProtectedControlPath(cand); hit {
				f := finding.Finding{
					ID:        finding.DeterministicID("control_file_guard", toolName, leaf.key, reason),
					Scanner:   "control_file_guard",
					RuleID:    "control_file_write_blocked",
					Category:  finding.CategoryContext,
					Severity:  config.SeverityCritical,
					Action:    config.ActionBlock,
					Location:  "mcp:tools/call:" + toolName,
					Reason:    "recognized file tool attempted to modify protected " + reason,
					Immutable: true,
				}
				return decision.Block(transport, "control_file_guard", blockreason.ToolPolicyDeny, f.Reason, f)
			}
		}
	}
	return decision.Allow(transport, "control_file_guard")
}

// MatchProtectedControlPath reports whether rawPath points to an agent control
// file, MCP/IDE configuration, Git hook, CI workflow, Watchman state, or
// sensitive credential file.
func MatchProtectedControlPath(rawPath string) (string, bool) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", false
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.ReplaceAll(p, "\x00", "")
	lower := strings.ToLower(p)
	// Strip leading drive letter for Windows-style paths (e.g., c:/foo).
	if len(lower) >= 3 && lower[0] >= 'a' && lower[0] <= 'z' && lower[1] == ':' && lower[2] == '/' {
		lower = lower[2:]
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(lower, "/"))
	base := path.Base(cleaned)

	if label, ok := protectedBasenames[base]; ok {
		return label + " (" + base + ")", true
	}
	if strings.HasPrefix(base, ".env.") {
		return "environment secrets file (" + base + ")", true
	}
	if strings.HasPrefix(base, "tool-baseline-") && strings.HasSuffix(base, ".json") {
		return "Watchman MCP baseline (" + base + ")", true
	}
	for _, seg := range protectedDirSegments {
		if strings.Contains(cleaned, seg.prefix) || strings.HasSuffix(cleaned, strings.TrimSuffix(seg.prefix, "/")) {
			if strings.HasSuffix(seg.prefix, "/") {
				if strings.Contains(cleaned, seg.prefix) {
					return seg.label, true
				}
			} else {
				return seg.label, true
			}
		}
	}
	return "", false
}

func isFileWriteTool(toolName string) bool {
	candidates := []string{toolName}
	if alias, ok := normalize.MCPToolNameAlias(toolName); ok && alias != toolName {
		candidates = append(candidates, alias)
	}
	for _, c := range candidates {
		// Strip MCP server namespace prefix like "filesystem:write_file" or "server__write_file".
		parts := strings.FieldsFunc(c, func(r rune) bool {
			return r == ':' || r == '/' || r == '.'
		})
		last := c
		if len(parts) > 0 {
			last = parts[len(parts)-1]
		}
		if idx := strings.LastIndex(last, "__"); idx >= 0 && idx+2 < len(last) {
			last = last[idx+2:]
		}
		if _, ok := fileWriteToolNames[collapseIdent(last)]; ok {
			return true
		}
	}
	return false
}

func collapseIdent(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
