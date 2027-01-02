// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package mediation implements the `watchman mediation` CLI commands.
package mediation

import (
	"crypto/ed25519"
	"encoding/json"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	dommed "github.com/Sourojitbanerjee/WatchmanAI/internal/mediation"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// Cmd returns the "watchman mediation" command group.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mediation",
		Short: "Parse and verify Watchman-Mediation RFC 8941 attestation headers",
	}
	cmd.AddCommand(verifyCmd())
	return cmd
}

func verifyCmd() *cobra.Command {
	var (
		pubKeys []string
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:   "verify <header-value>",
		Short: "Parse and optionally Ed25519-verify a Watchman-Mediation HTTP header",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := dommed.ParseHeader(args[0])
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			keyID := ""
			if len(pubKeys) > 0 {
				var trusted []ed25519.PublicKey
				for _, p := range pubKeys {
					pub, err := signing.LoadPublicKey(p)
					if err != nil {
						return cliutil.ExitCodeError(cliutil.ExitConfig, err)
					}
					trusted = append(trusted, pub)
				}
				keyID, err = env.Verify(trusted)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
				}
			}
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"status":         "VALID",
					"signed_checked": len(pubKeys) > 0,
					"keyid":          keyID,
					"envelope":       env,
				})
			}
			if len(pubKeys) > 0 {
				cmd.Printf("VALID signed mediation envelope: keyid=%s act=%s vd=%s hop=%d\n", keyID, env.Action, env.Verdict, env.Hop)
			} else {
				cmd.Printf("PARSED mediation envelope (signature not checked): act=%s vd=%s hop=%d\n", env.Action, env.Verdict, env.Hop)
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "trusted Ed25519 public key file(s) or literals")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit JSON output")
	return cmd
}
