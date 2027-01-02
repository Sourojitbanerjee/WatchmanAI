// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package cli wires the Watchman command tree using Cobra.
package cli

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/canary"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/contract"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/diag"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/discover"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/doctor"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/generate"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/git"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/mediation"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/pqcrypto"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/presets"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/rules"
	cliruntime "github.com/Sourojitbanerjee/WatchmanAI/internal/cli/runtime"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/scan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/scanapi"
	clisigning "github.com/Sourojitbanerjee/WatchmanAI/internal/cli/signing"
	clitelemetry "github.com/Sourojitbanerjee/WatchmanAI/internal/cli/telemetry"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

// Execute runs the Watchman root CLI command.
func Execute() error {
	return RootCmd().Execute()
}

// RootCmd constructs the Watchman CLI root command.
func RootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "watchman",
		Short: "AI-agent security firewall for verifiable egress and tool control",
		Long: `Watchman is an AI-agent security boundary that mediates agent network and
tool traffic, enforces security policies, and produces verifiable evidence.

Operating modes:
  strict      - Agent can only reach allowlisted API domains
  balanced    - Capability separation with monitored browsing (default)
  audit       - Evaluation label; ordinary findings observe only when enforce: false
  permissive  - Logs policy findings while retaining core floor protections

Quick start:
  watchman presets
  watchman generate config --preset balanced -o watchman.yaml
  watchman check --config watchman.yaml --url https://example.com
  watchman test --config watchman.yaml
  watchman scan .
  watchman skill-scan
  watchman explain https://169.254.169.254/latest/meta-data`,
		Version:       cliutil.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.SetOut(os.Stdout)
	cmd.SetErr(os.Stderr)

	var homeFlag string
	cmd.PersistentFlags().StringVar(&homeFlag, "home", "",
		"Watchman home directory (default ~/.watchman, or set WATCHMAN_HOME)")
	cmd.PersistentPreRun = func(c *cobra.Command, _ []string) {
		if c.Flags().Changed("home") {
			cliutil.WatchmanHome = homeFlag
		}
	}

	cmd.AddCommand(
		canary.Cmd(),
		contract.Cmd(),
		diag.CheckCmd(),
		diag.TestCmd(),
		diag.HealthCmd(),
		discover.Cmd(),
		doctor.Cmd(),
		evidence.Cmd(),
		explainCmd(),
		generate.Cmd(),
		git.Cmd(),
		mediation.Cmd(),
		pqcrypto.Cmd(),
		presets.Cmd(),
		rules.Cmd(),
		scan.Cmd(),
		scanapi.Cmd(),
		clisigning.Cmd(),
		clitelemetry.Cmd(),
		skillScanCmd(),
		versionCmd(),
	)
	cmd.AddCommand(
		cliruntime.RunCmd(),
		cliruntime.MCPCmd(),
		cliruntime.TLSCmd(),
		cliruntime.KillSwitchCmd(),
		cliruntime.ContainCmd(),
		cliruntime.ApproveCmd(),
		cliruntime.ExecCmd(),
		cliruntime.WrapCmd(),
		cliruntime.SandboxCmd(),
	)

	guardGroupingCommands(cmd)
	return cmd
}

// guardGroupingCommands ensures a parent command with subcommands rejects
// unknown positional tokens instead of falling through to help and exiting 0.
func guardGroupingCommands(cmd *cobra.Command) {
	for _, sub := range cmd.Commands() {
		guardGroupingCommands(sub)
	}
	if cmd.Runnable() || !cmd.HasSubCommands() {
		return
	}
	cmd.Args = cobra.NoArgs
	cmd.RunE = func(c *cobra.Command, _ []string) error {
		return c.Help()
	}
}
