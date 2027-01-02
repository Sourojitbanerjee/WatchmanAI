// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package scan implements the `watchman scan` CLI command for inspecting
// files at rest for invisible Unicode, bidi overrides, tag characters, and
// control-character smuggling.
package scan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/sarif"
)

const (
	exitFindings = 1
	exitError    = cliutil.ExitConfig
)

var severityRank = map[filescan.Severity]int{
	filescan.SeverityLow:  1,
	filescan.SeverityMed:  2,
	filescan.SeverityHigh: 3,
}

// Cmd constructs the "watchman scan" command.
func Cmd() *cobra.Command {
	var (
		jsonOutput  bool
		format      string
		maxBytes    int64
		exclude     []string
		minSeverity string
		includeDeps bool
		failOnSkip  bool
	)

	cmd := &cobra.Command{
		Use:   "scan [path...]",
		Short: "Scan files for invisible Unicode, bidi-control, and tag injection",
		Long: `Scan files or directories at rest for hidden Unicode characters planted in
agent-context and repository files (CLAUDE.md, AGENTS.md, GEMINI.md, SKILL.md,
SOUL.md, .cursorrules, .clinerules, .windsurfrules, scripts).

Exit codes:
  0  Clean (no gated findings)
  1  Findings at or above --min-severity detected
  2  Configuration/IO error, refused uninspectable agent-context file, or
     --fail-on-skip triggered`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			threshold, ok := severityRank[filescan.Severity(minSeverity)]
			if !ok {
				return cliutil.ExitCodeError(exitError,
					fmt.Errorf("invalid --min-severity %q (want high, medium, or low)", minSeverity))
			}
			if len(args) == 0 {
				args = []string{"."}
			}

			res, err := filescan.ScanPaths(args, filescan.Options{
				MaxFileBytes:     maxBytes,
				ExtraExcludeDirs: exclude,
				IncludeDepDirs:   includeDeps,
			})
			if err != nil {
				return cliutil.ExitCodeError(exitError, err)
			}

			outFmt := format
			if jsonOutput && !cmd.Flags().Changed("format") {
				outFmt = "json"
			}
			switch outFmt {
			case "text", "json", "sarif":
			default:
				return cliutil.ExitCodeError(exitError,
					fmt.Errorf("invalid --format %q (want text, json, or sarif)", outFmt))
			}
			if outFmt == "json" {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if encErr := enc.Encode(res); encErr != nil {
					return cliutil.ExitCodeError(exitError, encErr)
				}
			} else if outFmt == "sarif" {
				inputs := make([]sarif.FindingInput, 0, len(res.Findings))
				for _, f := range res.Findings {
					inputs = append(inputs, sarif.FindingInput{
						RuleID:   "unicode/" + string(f.Category),
						RuleDesc: f.Name,
						Level:    sarif.MapSeverity(string(f.Severity)),
						Message:  fmt.Sprintf("%s %s (%s)", f.CodePoint, f.Name, f.Category),
						Path:     f.Path,
						Line:     f.Line,
						Column:   f.Col,
					})
				}
				b, merr := sarif.Build("Watchman scan", cliutil.Version, inputs).MarshalIndent()
				if merr != nil {
					return cliutil.ExitCodeError(exitError, merr)
				}
				_, _ = cmd.OutOrStdout().Write(b)
			} else {
				w := bufio.NewWriter(cmd.OutOrStdout())
				res.WriteReport(w)
			}

			if len(res.Refused) > 0 {
				return cliutil.ExitCodeError(exitError,
					fmt.Errorf("scan could not inspect %d agent-context file(s); their content is unknown", len(res.Refused)))
			}
			if failOnSkip && len(res.Skipped) > 0 {
				return cliutil.ExitCodeError(exitError,
					fmt.Errorf("scan skipped %d file(s); rerun without --fail-on-skip to allow skips", len(res.Skipped)))
			}
			if explicitSkipped := explicitlySkippedFiles(args, res.Skipped); explicitSkipped > 0 {
				return cliutil.ExitCodeError(exitError,
					fmt.Errorf("scan skipped %d explicitly requested file(s)", explicitSkipped))
			}

			gating := 0
			for _, f := range res.Findings {
				if severityRank[f.Severity] >= threshold {
					gating++
				}
			}
			if gating > 0 {
				return cliutil.ExitCodeError(exitFindings,
					fmt.Errorf("%w: %d at/above %s in %d file(s)",
						filescan.ErrFindings, gating, minSeverity, res.FilesScanned))
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "emit findings as JSON")
	cmd.Flags().StringVar(&format, "format", "text", "output format: text, json, or sarif")
	cmd.Flags().Int64Var(&maxBytes, "max-bytes", 0, "skip files larger than N bytes (default 5 MiB)")
	cmd.Flags().StringSliceVar(&exclude, "exclude", nil, "additional directory names to skip")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "high", "minimum severity that causes a non-zero exit (high|medium|low)")
	cmd.Flags().BoolVar(&includeDeps, "include-deps", false, "also scan dependency/VCS dirs (node_modules, vendor, .git)")
	cmd.Flags().BoolVar(&failOnSkip, "fail-on-skip", false, "exit 2 if any file is skipped")

	return cmd
}

func explicitlySkippedFiles(args []string, skipped []filescan.Skip) int {
	if len(skipped) == 0 {
		return 0
	}
	explicitFiles := map[string]struct{}{}
	for _, arg := range args {
		clean := filepath.Clean(arg)
		info, err := os.Lstat(clean)
		if err != nil || info.IsDir() {
			continue
		}
		explicitFiles[clean] = struct{}{}
	}
	if len(explicitFiles) == 0 {
		return 0
	}
	var n int
	for _, sk := range skipped {
		if _, ok := explicitFiles[filepath.Clean(sk.Path)]; ok {
			n++
		}
	}
	return n
}
