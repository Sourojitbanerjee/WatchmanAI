// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/integrity"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func mcpIntegrityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "integrity",
		Short: "Generate, verify, and Ed25519-sign MCP server binary/script integrity manifests",
	}
	cmd.AddCommand(
		mcpIntegrityGenerateCmd(),
		mcpIntegrityVerifyCmd(),
		mcpIntegritySignCmd(),
		mcpIntegrityVerifySigCmd(),
	)
	return cmd
}

func mcpIntegrityGenerateCmd() *cobra.Command {
	var (
		outPath string
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:   "generate <file-or-dir>",
		Short: "Generate a canonical SHA-256 integrity manifest for an MCP server target",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := integrity.Generate(args[0])
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if outPath != "" {
				if err := integrity.Save(m, outPath); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			}
			if jsonOut || outPath == "" {
				b, err := m.CanonicalBytes()
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
				}
				_, _ = cmd.OutOrStdout().Write(b)
				return nil
			}
			cmd.Printf("Wrote MCP integrity manifest (%d file(s), %s) to %s\n", len(m.Files), m.Digest, outPath)
			return nil
		},
	}
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output manifest JSON path (default: stdout)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit manifest JSON to stdout")
	return cmd
}

func mcpIntegrityVerifyCmd() *cobra.Command {
	var (
		target  string
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:   "verify <manifest.json>",
		Short: "Verify on-disk MCP server files against a SHA-256 integrity manifest",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := integrity.Load(args[0])
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			res := integrity.Verify(m, target)
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				_ = enc.Encode(res)
			} else if res.OK {
				cmd.Printf("OK: verified %d file(s) (%s)\n", res.Checked, res.Digest)
			} else {
				cmd.Printf("FAILED: modified=%v missing=%v added=%v refused=%v\n",
					res.Modified, res.Missing, res.Added, res.Refused)
			}
			if !res.OK {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, errors.New("MCP integrity verification failed"))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "override root path recorded in manifest")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit JSON verification result")
	return cmd
}

func mcpIntegritySignCmd() *cobra.Command {
	var (
		keyPath string
		sigPath string
	)
	cmd := &cobra.Command{
		Use:   "sign <manifest.json>",
		Short: "Sign an MCP integrity manifest with an Ed25519 private key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--key is required"))
			}
			priv, err := signing.LoadPrivateKeyFile(keyPath)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if sigPath == "" {
				sigPath = args[0] + signing.SigExtension
			}
			if err := integrity.Sign(args[0], sigPath, priv); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cmd.Printf("Signed %s -> %s\n", args[0], sigPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "", "Ed25519 private key file")
	cmd.Flags().StringVar(&sigPath, "sig", "", "output detached signature path (default: <manifest>.sig)")
	return cmd
}

func mcpIntegrityVerifySigCmd() *cobra.Command {
	var (
		pubPath string
		sigPath string
	)
	cmd := &cobra.Command{
		Use:   "verify-signature <manifest.json>",
		Short: "Verify a detached Ed25519 signature over an MCP integrity manifest",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if pubPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--pub is required"))
			}
			pub, err := signing.LoadPublicKeyFile(pubPath)
			if err != nil {
				if raw, rerr := os.ReadFile(pubPath); rerr == nil {
					if parsed, perr := signing.DecodePublicKey(string(raw)); perr == nil {
						pub = parsed
						err = nil
					}
				}
			}
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			m, err := integrity.VerifySignature(args[0], sigPath, pub)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("signature verification failed: %w", err))
			}
			cmd.Printf("VALID signature: %d file(s), %s\n", len(m.Files), m.Digest)
			return nil
		},
	}
	cmd.Flags().StringVar(&pubPath, "pub", "", "Ed25519 public key file")
	cmd.Flags().StringVar(&sigPath, "sig", "", "detached signature path (default: <manifest>.sig)")
	return cmd
}
