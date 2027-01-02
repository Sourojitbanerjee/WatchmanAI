// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package git implements the `watchman git` CLI subcommand for scanning diffs
// prior to commit or merge.
package git

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/gitguard"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/sarif"
)

const maxDiffStdinBytes = 64 * 1024 * 1024

// Cmd constructs the "watchman git" command tree.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "git",
		Short: "Git diff and pre-commit security checks",
	}
	cmd.AddCommand(scanDiffCmd())
	return cmd
}

func scanDiffCmd() *cobra.Command {
	var (
		configFile string
		format     string
		staged     bool
		revRange   string
		repoDir    string
		useStdin   bool
	)
	cmd := &cobra.Command{
		Use:   "scan-diff",
		Short: "Scan added lines in a git diff for leaked secrets and hidden Unicode",
		Long: `Inspect only added (+) lines from stdin (--stdin), staged changes (--staged),
or a git revision range (--range base..head) for credentials, seed phrases,
canary tokens, and invisible/bidi Unicode characters.

Exit codes:
  0  Clean
  1  Findings detected
  2  Configuration, git, or IO error`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmtLower := strings.ToLower(strings.TrimSpace(format))
			if fmtLower != "text" && fmtLower != "json" && fmtLower != "sarif" {
				return cliutil.ExitCodeError(cliutil.ExitConfig,
					fmt.Errorf("invalid --format %q (want text, json, or sarif)", format))
			}
			cfg := config.Defaults()
			if configFile != "" {
				loaded, err := config.Load(configFile)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				cfg = loaded
			}
			var diffText string
			var err error
			if useStdin {
				raw, rerr := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxDiffStdinBytes+1))
				if rerr != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, rerr)
				}
				if len(raw) > maxDiffStdinBytes {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("stdin diff exceeds %d byte cap", maxDiffStdinBytes))
				}
				diffText = string(raw)
			} else {
				diffText, err = gitguard.RunGitDiff(cmd.Context(), repoDir, staged, revRange)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			}

			res, err := gitguard.ScanDiffText(cmd.Context(), cfg, diffText)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}

			switch fmtLower {
			case "json":
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				_ = enc.Encode(res)
			case "sarif":
				inputs := make([]sarif.FindingInput, 0, len(res.Findings))
				for _, f := range res.Findings {
					inputs = append(inputs, sarif.FindingInput{
						RuleID:   f.Scanner + "/" + f.RuleID,
						RuleDesc: f.RuleID,
						Level:    sarif.MapSeverity(f.Severity),
						Message:  f.Reason,
						Path:     f.Path,
						Line:     f.Line,
						Column:   f.Col,
					})
				}
				b, merr := sarif.Build("Watchman git scan-diff", cliutil.Version, inputs).MarshalIndent()
				if merr != nil {
					return cliutil.ExitCodeError(cliutil.ExitGeneral, merr)
				}
				_, _ = cmd.OutOrStdout().Write(b)
			default:
				if len(res.Findings) == 0 {
					cmd.Printf("Clean: scanned %d added line(s), 0 findings.\n", res.LinesScanned)
				} else {
					for _, f := range res.Findings {
						cmd.Printf("%s:%d [%s] %s/%s: %s\n", f.Path, f.Line, f.Severity, f.Scanner, f.RuleID, f.Reason)
					}
					cmd.Printf("Scanned %d added line(s), %d finding(s).\n", res.LinesScanned, len(res.Findings))
				}
			}
			if len(res.Findings) > 0 {
				return cliutil.ExitCodeError(1, gitguard.ErrFindings)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&format, "format", "text", "output format: text, json, or sarif")
	cmd.Flags().BoolVar(&staged, "staged", false, "scan staged changes (git diff --cached)")
	cmd.Flags().StringVar(&revRange, "range", "", "git revision range (e.g. origin/main..HEAD)")
	cmd.Flags().StringVar(&repoDir, "dir", "", "repository working directory")
	cmd.Flags().BoolVar(&useStdin, "stdin", false, "read unified git diff from stdin")
	return cmd
}
