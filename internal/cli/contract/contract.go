// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package contract implements the `watchman contract` CLI commands for
// Learn-and-Lock behavioral contract generation, signing, and verification.
package contract

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domcontract "github.com/Sourojitbanerjee/WatchmanAI/internal/contract"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// Cmd returns the "watchman contract" command group.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "contract",
		Short: "Learn, sign, inspect, and verify agent behavioral contracts",
		Long: `Build signed Learn-and-Lock behavioral contracts (watchman.contract/v1) from
verified flight-recorder evidence to lock allowed MCP methods, tools, and domains.`,
	}
	cmd.AddCommand(learnCmd(), signCmd(), verifyCmd(), inspectCmd())
	return cmd
}

func learnCmd() *cobra.Command {
	var (
		agentID    string
		outPath    string
		pubKeys    []string
		requireSig bool
	)
	cmd := &cobra.Command{
		Use:   "learn <evidence-dir>",
		Short: "Learn an unsigned behavioral contract from verified flight-recorder evidence",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var trusted []ed25519.PublicKey
			for _, p := range pubKeys {
				pub, err := signing.LoadPublicKey(p)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				trusted = append(trusted, pub)
			}
			c, err := domcontract.LearnFromEvidence(args[0], agentID, trusted, requireSig)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			if outPath != "" {
				if err := c.Save(filepath.Clean(outPath)); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				cmd.Printf("Wrote behavioral contract (%d methods, %d tools, %d domains) to %s\n",
					len(c.Methods), len(c.Tools), len(c.Domains), outPath)
				return nil
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(c)
		},
	}
	cmd.Flags().StringVar(&agentID, "agent", "", "filter learned evidence to a specific agent_id")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output contract JSON path (default: stdout)")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "trusted Ed25519 receipt public key(s)")
	cmd.Flags().BoolVar(&requireSig, "require-signature", false, "require valid signatures on source evidence")
	return cmd
}

func signCmd() *cobra.Command {
	var (
		keyPath string
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "sign <contract.json>",
		Short: "Sign a behavioral contract using an Ed25519 contract-compile-signing key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--key is required"))
			}
			priv, err := signing.LoadPrivateKeyFileForPurpose(keyPath, signing.PurposeContractCompileSigning)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			c, err := domcontract.Load(args[0], "")
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := c.Sign(priv); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			target := args[0]
			if outPath != "" {
				target = outPath
			}
			if err := c.Save(filepath.Clean(target)); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cmd.Printf("Signed behavioral contract written to %s (key_id=%s)\n", target, c.KeyID)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "", "Ed25519 private key file (purpose: contract-compile-signing)")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output signed contract path (default: overwrite input)")
	return cmd
}

func verifyCmd() *cobra.Command {
	var pubKey string
	cmd := &cobra.Command{
		Use:   "verify <contract.json>",
		Short: "Verify a signed behavioral contract against an Ed25519 public key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if pubKey == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--pub is required"))
			}
			c, err := domcontract.Load(args[0], pubKey)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			cmd.Printf("VALID contract: schema=%s key_id=%s methods=%d tools=%d domains=%d\n",
				c.Schema, c.KeyID, len(c.Methods), len(c.Tools), len(c.Domains))
			return nil
		},
	}
	cmd.Flags().StringVar(&pubKey, "pub", "", "trusted Ed25519 public key file or literal")
	return cmd
}

func inspectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <contract.json>",
		Short: "Print a summary of a behavioral contract",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := domcontract.Load(args[0], "")
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cmd.Println(fmt.Sprintf("Schema:  %s", c.Schema))
			cmd.Println(fmt.Sprintf("Agent:   %s", c.AgentID))
			cmd.Println(fmt.Sprintf("Signed:  %t (key_id=%s)", c.Signature != "", c.KeyID))
			cmd.Println(fmt.Sprintf("Methods: %v", c.Methods))
			cmd.Println(fmt.Sprintf("Tools:   %v", c.Tools))
			cmd.Println(fmt.Sprintf("Domains: %v", c.Domains))
			return nil
		},
	}
}
