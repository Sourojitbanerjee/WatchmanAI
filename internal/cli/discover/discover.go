// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package discover implements `watchman discover`, a read-only local scanner
// that detects AI agent MCP configurations (Claude Code, Cursor, VS Code,
// Windsurf) without exposing secret values or mutating user files.
package discover

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// ServerInfo summarizes one discovered MCP server entry with secret values redacted.
type ServerInfo struct {
	Client  string `json:"client"`
	Source  string `json:"source"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // "stdio" | "http"
	Wrapped bool   `json:"wrapped_by_watchman"`
}

// Report aggregates all discovered local agent MCP integrations.
type Report struct {
	Servers []ServerInfo `json:"servers"`
	Scanned []string     `json:"scanned_files"`
}

// Cmd constructs the "watchman discover" command.
func Cmd() *cobra.Command {
	var (
		dir     string
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Read-only discovery of local AI agent MCP configs (secrets never printed)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rep := Scan(dir)
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				_ = enc.Encode(rep)
				return nil
			}
			if len(rep.Servers) == 0 {
				cmd.Printf("No MCP server definitions discovered (%d file(s) checked).\n", len(rep.Scanned))
				return nil
			}
			cmd.Printf("Discovered %d MCP server(s) across %d file(s):\n", len(rep.Servers), len(rep.Scanned))
			for _, s := range rep.Servers {
				status := "UNWRAPPED"
				if s.Wrapped {
					status = "WRAPPED"
				}
				cmd.Printf("  [%-9s] %-12s %-24s (%s) %s\n", status, s.Client, s.Name, s.Kind, s.Source)
			}
			cmd.Println("\nTip: wrap any stdio MCP server via `watchman mcp proxy --config watchman.yaml -- <cmd> [args...]`")
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", ".", "project root directory to inspect")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit JSON discovery report")
	return cmd
}

type candidate struct {
	client string
	path   string
}

// Scan inspects well-known project and user-home MCP JSON config locations
// read-only, skipping symlinks and never returning env/token values.
func Scan(projectDir string) Report {
	var candidates []candidate
	if strings.TrimSpace(projectDir) == "" {
		projectDir = "."
	}
	root := filepath.Clean(projectDir)
	candidates = append(candidates,
		candidate{"claude", filepath.Join(root, ".mcp.json")},
		candidate{"cursor", filepath.Join(root, ".cursor", "mcp.json")},
		candidate{"vscode", filepath.Join(root, ".vscode", "mcp.json")},
	)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			candidate{"claude", filepath.Join(home, ".claude.json")},
			candidate{"claude", filepath.Join(home, ".claude", "settings.json")},
			candidate{"cursor", filepath.Join(home, ".cursor", "mcp.json")},
			candidate{"windsurf", filepath.Join(home, ".codeium", "windsurf", "mcp_config.json")},
		)
	}
	if cliutil.WatchmanHome != "" {
		candidates = append(candidates, candidate{"watchman", filepath.Join(cliutil.WatchmanHome, "watchman.yaml")})
	}

	var rep Report
	seenFiles := map[string]struct{}{}
	for _, c := range candidates {
		clean := filepath.Clean(c.path)
		if _, dup := seenFiles[clean]; dup {
			continue
		}
		if _, err := os.Lstat(clean); err != nil {
			continue
		}
		seenFiles[clean] = struct{}{}
		rep.Scanned = append(rep.Scanned, clean)
		if !strings.HasSuffix(strings.ToLower(clean), ".json") {
			continue
		}
		raw, err := securefile.Read(clean, securefile.Options{MaxBytes: 2 * 1024 * 1024, RejectSymlink: true})
		if err != nil {
			continue
		}
		rep.Servers = append(rep.Servers, parseMCPJSON(c.client, clean, raw)...)
	}
	sort.Slice(rep.Servers, func(i, j int) bool {
		if rep.Servers[i].Client != rep.Servers[j].Client {
			return rep.Servers[i].Client < rep.Servers[j].Client
		}
		return rep.Servers[i].Name < rep.Servers[j].Name
	})
	return rep
}

func parseMCPJSON(client, source string, raw []byte) []ServerInfo {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	rawServers, ok := doc["mcpServers"]
	if !ok {
		rawServers, ok = doc["servers"]
	}
	if !ok {
		return nil
	}
	var servers map[string]struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
		URL     string   `json:"url"`
	}
	if err := json.Unmarshal(rawServers, &servers); err != nil {
		return nil
	}
	out := make([]ServerInfo, 0, len(servers))
	for name, spec := range servers {
		kind := "stdio"
		if strings.TrimSpace(spec.URL) != "" {
			kind = "http"
		}
		base := strings.ToLower(filepath.Base(strings.TrimSpace(spec.Command)))
		wrapped := base == "watchman" || base == "watchman.exe"
		out = append(out, ServerInfo{
			Client:  client,
			Source:  source,
			Name:    name,
			Kind:    kind,
			Wrapped: wrapped,
		})
	}
	return out
}
