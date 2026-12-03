// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package presets provides Watchman's built-in configuration preset inspection.
package presets

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/configs"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// Preset identifiers beyond the base mode names.
const (
	PresetClaudeCode   = "claude-code"
	PresetCursor       = "cursor"
	PresetGenericAgent = "generic-agent"
	PresetHostileModel = "hostile-model"
)

// All enumerates every built-in Watchman configuration preset in display order.
var All = []string{
	config.ModeStrict,
	config.ModeBalanced,
	config.ModeAudit,
	PresetClaudeCode,
	PresetCursor,
	PresetGenericAgent,
	PresetHostileModel,
}

// ValidNames and FlagHelp describe accepted --preset values.
var (
	ValidNames = strings.Join(All, ", ")
	FlagHelp   = "config preset: " + ValidNames
)

// Info summarizes a built-in Watchman preset.
type Info struct {
	Name          string
	Mode          string
	DefaultAction string
	Reachability  string
	Description   string
}

// Cmd returns the "watchman presets" command.
func Cmd() *cobra.Command {
	return &cobra.Command{
		Use:   "presets",
		Short: "List built-in configuration presets",
		Long:  "List every built-in preset accepted by `watchman generate config --preset <name>`.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return PrintList(cmd.OutOrStdout())
		},
	}
}

// PrintList renders all built-in presets in a tabular summary.
func PrintList(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "NAME\tMODE\tDEFAULT ACTION\tREACHABILITY"); err != nil {
		return fmt.Errorf("writing presets header: %w", err)
	}
	for _, info := range List() {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", info.Name, info.Mode, info.DefaultAction, info.Reachability); err != nil {
			return fmt.Errorf("writing preset %q: %w", info.Name, err)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("flushing presets table: %w", err)
	}
	return nil
}

// List loads and summarizes every built-in preset.
func List() []Info {
	out := make([]Info, 0, len(All))
	for _, name := range All {
		cfg, err := Config(name)
		if err != nil {
			out = append(out, Info{
				Name:          name,
				Mode:          "invalid",
				DefaultAction: "invalid",
				Reachability:  err.Error(),
			})
			continue
		}
		out = append(out, Info{
			Name:          name,
			Mode:          cfg.Mode,
			DefaultAction: defaultAction(cfg),
			Reachability:  reachability(cfg),
			Description:   description(name),
		})
	}
	return out
}

// YAML returns the embedded raw YAML bytes for a named preset.
func YAML(name string) ([]byte, error) {
	data, _, err := loadPreset(name)
	return data, err
}

// Config parses and validates a named built-in preset.
func Config(name string) (*config.Config, error) {
	_, cfg, err := loadPreset(name)
	return cfg, err
}

func loadPreset(name string) ([]byte, *config.Config, error) {
	data, ok := configs.Preset(name)
	if !ok {
		return nil, nil, fmt.Errorf("unknown preset %q (available: %s)", name, ValidNames)
	}
	cfg, err := config.LoadBytes(data)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid built-in preset %q: %w", name, err)
	}
	return data, cfg, nil
}

func defaultAction(cfg *config.Config) string {
	if !cfg.EnforceEnabled() {
		return "warn (ordinary findings; safety controls still enforced)"
	}
	if cfg.ResponseScanning.Action != "" {
		return cfg.ResponseScanning.Action
	}
	return config.ActionWarn
}

func reachability(cfg *config.Config) string {
	if cfg.Mode == config.ModeStrict {
		return fmt.Sprintf("allowlist-only (%d allowlist, %d blocklist)", len(cfg.APIAllowlist), len(cfg.FetchProxy.Monitoring.Blocklist))
	}
	if !cfg.EnforceEnabled() {
		return fmt.Sprintf("audit/blocklist (%d blocklist, allowlist not enforced)", len(cfg.FetchProxy.Monitoring.Blocklist))
	}
	return fmt.Sprintf("blocklist posture (%d blocklist, %d allowlist available)", len(cfg.FetchProxy.Monitoring.Blocklist), len(cfg.APIAllowlist))
}

func description(name string) string {
	switch name {
	case config.ModeStrict:
		return "Agent can only reach allowlisted API domains."
	case config.ModeBalanced:
		return "General-purpose monitored browsing posture."
	case config.ModeAudit:
		return "Evaluation mode; logs ordinary findings with enforce disabled."
	case PresetClaudeCode:
		return "Coding-agent preset with stricter response and MCP blocking."
	case PresetCursor:
		return "IDE coding-agent preset with Cursor and package ecosystems."
	case PresetGenericAgent:
		return "Broad onboarding preset for autonomous agents."
	case PresetHostileModel:
		return "Strict posture for untrusted model outputs."
	default:
		return ""
	}
}
