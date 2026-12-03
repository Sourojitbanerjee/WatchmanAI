// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show Watchman version and build metadata",
		Long: `Display Watchman version, build date, git commit, and Go toolchain version.

Build metadata is injected via -ldflags when building with "make build".`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			cmd.Printf("watchman version %s\n", cliutil.Version)
			cmd.Printf("  build date: %s\n", cliutil.BuildDate)
			cmd.Printf("  git commit: %s\n", cliutil.GitCommit)
			cmd.Printf("  go version: %s\n", cliutil.GoVersion)
		},
	}
}
