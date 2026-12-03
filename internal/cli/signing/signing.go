// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package signing implements the `watchman signing` CLI commands for generating
// Ed25519 purpose-bound keys, signing rule/artifact files, verifying detached
// signatures, and inspecting SHA-256 key fingerprints.
package signing

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domsign "github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// Cmd returns the "watchman signing" command group.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "signing",
		Short: "Generate Ed25519 keys, sign files, and verify detached signatures",
		Long: `Manage Ed25519 purpose-bound signing keys and detached signatures (.sig)
used to authenticate external rule bundles and future Watchman signed artifacts.`,
	}
	cmd.AddCommand(
		keygenCmd(),
		signCmd(),
		verifyCmd(),
		fingerprintCmd(),
	)
	return cmd
}

func keygenCmd() *cobra.Command {
	var (
		outPrefix string
		purpose   string
	)
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate a purpose-bound Ed25519 key pair",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kp := domsign.KeyPurpose(purpose)
			if err := kp.Validate(); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			pub, priv, err := domsign.GenerateKeyPair()
			if err != nil {
				return err
			}
			keyPath := outPrefix + ".key.json"
			pubPath := outPrefix + ".pub"
			pubHexPath := outPrefix + ".pub.hex"
			if err := domsign.SavePrivateKeyJSON(priv, kp, keyPath); err != nil {
				return err
			}
			if err := domsign.SavePublicKey(pub, pubPath); err != nil {
				return err
			}
			if err := domsign.SavePublicKeyHexFromPrivateKey(priv, pubHexPath, 0o644); err != nil {
				return err
			}
			fp, err := domsign.Fingerprint(pub)
			if err != nil {
				return err
			}
			pubHex, err := domsign.PublicKeyHexFromPrivateKey(priv)
			if err != nil {
				return err
			}
			cmd.Printf("Generated Ed25519 key pair (purpose=%s)\n", kp)
			cmd.Printf("  Private key: %s (mode 0600)\n", filepath.Clean(keyPath))
			cmd.Printf("  Public key:  %s\n", filepath.Clean(pubPath))
			cmd.Printf("  Public hex:  %s (%s)\n", filepath.Clean(pubHexPath), pubHex)
			cmd.Printf("  Fingerprint: %s\n", fp)
			return nil
		},
	}
	cmd.Flags().StringVar(&outPrefix, "out", "watchman-rules", "output file path prefix for .key.json, .pub, and .pub.hex")
	cmd.Flags().StringVar(&purpose, "purpose", string(domsign.PurposeRulesOfficialSigning), "cryptographic key purpose binding")
	return cmd
}

func signCmd() *cobra.Command {
	var (
		keyPath string
		sigPath string
		purpose string
	)
	cmd := &cobra.Command{
		Use:   "sign <file>",
		Short: "Sign a file with a purpose-bound Ed25519 private key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--key is required"))
			}
			var priv []byte
			var err error
			if purpose != "" {
				kp := domsign.KeyPurpose(purpose)
				if err := kp.Validate(); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				priv, err = domsign.LoadPrivateKeyFileForPurposeStrict(keyPath, kp)
			} else {
				priv, err = domsign.LoadPrivateKeyFile(keyPath)
			}
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			sig, err := domsign.SignFile(args[0], priv)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			targetSig := sigPath
			if targetSig == "" {
				targetSig = args[0] + domsign.SigExtension
			}
			if err := domsign.SaveSignature(sig, targetSig); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			cmd.Printf("Signed %s -> %s\n", filepath.Clean(args[0]), filepath.Clean(targetSig))
			return nil
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "", "path to private key (.key.json or versioned header format)")
	cmd.Flags().StringVar(&sigPath, "sig", "", "output detached signature path (default <file>.sig)")
	cmd.Flags().StringVar(&purpose, "purpose", "", "enforce strict JSON key purpose binding")
	return cmd
}

func verifyCmd() *cobra.Command {
	var (
		pubPath string
		sigPath string
	)
	cmd := &cobra.Command{
		Use:   "verify <file>",
		Short: "Verify a file against its detached Ed25519 signature",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if pubPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--pub is required"))
			}
			pub, err := domsign.LoadPublicKeyAsOpened(pubPath)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := domsign.VerifyFile(args[0], sigPath, pub); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			cmd.Printf("Verified: OK (%s)\n", filepath.Clean(args[0]))
			return nil
		},
	}
	cmd.Flags().StringVar(&pubPath, "pub", "", "path or inline literal Ed25519 public key")
	cmd.Flags().StringVar(&sigPath, "sig", "", "detached signature path (default <file>.sig)")
	return cmd
}

func fingerprintCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "fingerprint <pub-key-or-path>",
		Short: "Print the SHA-256 fingerprint of an Ed25519 public key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pub, err := domsign.LoadPublicKeyAsOpened(args[0])
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			fp, err := domsign.Fingerprint(pub)
			if err != nil {
				return err
			}
			cmd.Println(fp)
			return nil
		},
	}
}
