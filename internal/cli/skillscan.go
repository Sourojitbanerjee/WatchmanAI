// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/skillscan"
)

const (
	skillScanExitFindings = 1
	skillScanExitError    = cliutil.ExitConfig
)

func skillScanCmd() *cobra.Command {
	var (
		lockFile        string
		allowlistFile   string
		minSeverity     string
		baseline        bool
		update          bool
		includeDeps     bool
		jsonOutput      bool
		inventoryOnly   bool
		skipContentScan bool
	)

	cmd := &cobra.Command{
		Use:   "skill-scan [path...]",
		Short: "Inventory skill files and detect drift, exfil combos, hidden Unicode, secrets, and injection",
		Long: `Inventory local agent skill files and referenced scripts, inspect them for
dangerous source-to-sink combos, hidden Unicode characters, embedded secrets,
and prompt-injection directives, and optionally maintain or verify a baseline lock.

Exit codes:
  0  No gated findings
  1  Findings at/above --min-severity, or lock refused due to uninspectable content
  2  Scan/config/IO error`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			threshold := skillscan.Severity(minSeverity)
			if !skillscan.ValidateSeverity(threshold) {
				return cliutil.ExitCodeError(skillScanExitError,
					fmt.Errorf("invalid --min-severity %q (want high, medium, or low)", minSeverity))
			}
			opts := skillscan.Options{
				Paths:           args,
				LockFile:        lockFile,
				AllowlistFile:   allowlistFile,
				Baseline:        baseline,
				Update:          update,
				IncludeDeps:     includeDeps,
				InventoryOnly:   inventoryOnly,
				SkipContentScan: skipContentScan,
			}
			res, err := skillscan.Scan(opts)
			if err != nil {
				return cliutil.ExitCodeError(skillScanExitError, err)
			}
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if encErr := enc.Encode(res); encErr != nil {
					return cliutil.ExitCodeError(skillScanExitError, encErr)
				}
			} else {
				res.WriteReport(cmd.OutOrStdout())
			}
			if res.LockRefused {
				return cliutil.ExitCodeError(skillScanExitFindings,
					fmt.Errorf("baseline lock refused because one or more files could not be inspected"))
			}
			if gated := res.GatedFindings(threshold); len(gated) > 0 {
				return cliutil.ExitCodeError(skillScanExitFindings,
					fmt.Errorf("%w: %d at/above %s", skillscan.ErrFindings, len(gated), minSeverity))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&lockFile, "lock-file", "", "compare against or write to this lock file")
	cmd.Flags().BoolVar(&baseline, "baseline", false, "write baseline inventory to --lock-file (or ./"+skillscan.DefaultLockFile()+")")
	cmd.Flags().BoolVar(&update, "update", false, "update lock file after review")
	cmd.Flags().StringVar(&allowlistFile, "allowlist", "", "YAML file of exact reviewed combo fingerprints to suppress")
	cmd.Flags().StringVar(&minSeverity, "min-severity", string(skillscan.SeverityHigh), "minimum severity that causes exit code 1 (high|medium|low)")
	cmd.Flags().BoolVar(&includeDeps, "include-deps", false, "include dependency installation commands in capability inventory")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "emit inventory and findings as JSON")
	cmd.Flags().BoolVar(&inventoryOnly, "inventory-only", false, "emit capability inventory only; suppress findings")
	cmd.Flags().BoolVar(&skipContentScan, "skip-content-scan", false, "skip DLP secret and prompt-injection scanning inside skill files")

	return cmd
}
