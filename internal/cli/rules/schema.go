// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domrules "github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
)

func rulesSchemaCmd() *cobra.Command {
	var allowDev bool

	cmd := &cobra.Command{
		Use:   "schema",
		Short: "Export Watchman's rule-bundle validation schema contract as JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ver := cliutil.Version
			rev := cliutil.GitCommit
			if !cliutil.HasExactBuildIdentity() {
				if !allowDev {
					return cliutil.ExitCodeError(cliutil.ExitConfig,
						fmt.Errorf("export rule schema: exact build version and commit are unavailable (pass --allow-dev for development builds)"))
				}
				if ver == "" || ver == "unknown" {
					ver = cliutil.DisplayVersion()
				}
				if rev == "" || rev == "unknown" {
					rev = "dev"
				}
			}
			contract, err := domrules.BuildRuleSchemaContract(ver, rev)
			if err != nil {
				return fmt.Errorf("export rule schema: %w", err)
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(contract)
		},
	}
	cmd.Flags().BoolVar(&allowDev, "allow-dev", false, "allow schema export without release ldflags identity")
	return cmd
}
