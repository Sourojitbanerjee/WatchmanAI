// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package main is the entry point for the watchman CLI.
package main

import (
	"fmt"
	"os"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

func main() {
	if err := cli.Execute(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(cliutil.ExitCodeOf(err))
	}
}
