// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package pqcrypto implements the `watchman pq` CLI commands for hybrid
// post-quantum cryptography (RFC 9180 ML-KEM+ECDH HPKE sealing and dual
// Ed25519 + FIPS 205 SLH-DSA-SHAKE-128f signatures).
package pqcrypto

import (
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	dompq "github.com/Sourojitbanerjee/WatchmanAI/internal/pqcrypto"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// Cmd returns the "watchman pq" command group.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pq",
		Short: "Hybrid post-quantum cryptography (ML-KEM HPKE sealing & Ed25519+SLH-DSA signatures)",
		Long: `Standards-based hybrid post-quantum primitives built purely on Go 1.26 stdlib:
  - KEM Sealing:     RFC 9180 HPKE (ML-KEM-768+X25519 / ML-KEM-1024+P-384 + AES-256-GCM)
  - Dual Signatures: Ed25519 + FIPS 205 SLH-DSA-SHAKE-128f (strict AND verification)`,
	}
	cmd.AddCommand(keygenSigCmd(), signCmd(), verifyCmd(), keygenKEMCmd(), sealCmd(), openCmd())
	return cmd
}

func keygenSigCmd() *cobra.Command {
	var (
		privOut string
		pubOut  string
	)
	cmd := &cobra.Command{
		Use:   "keygen-sig",
		Short: "Generate a hybrid Ed25519 + SLH-DSA-SHAKE-128f signing keypair",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if privOut == "" || pubOut == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--priv-out and --pub-out are required"))
			}
			pub, priv, err := dompq.GenerateHybridSigKeyPair()
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			pubJSON, err := dompq.MarshalJSONIndent(pub)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			privJSON, err := dompq.MarshalJSONIndent(priv)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			if err := atomicfile.Write(filepath.Clean(privOut), privJSON, 0o600); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := atomicfile.Write(filepath.Clean(pubOut), pubJSON, 0o644); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cmd.Printf("Generated hybrid PQ signing keypair (key_id=%s)\n  private: %s (0600)\n  public:  %s\n",
				pub.KeyID, privOut, pubOut)
			return nil
		},
	}
	cmd.Flags().StringVar(&privOut, "priv-out", "", "output private key JSON path (0600)")
	cmd.Flags().StringVar(&pubOut, "pub-out", "", "output public key JSON path")
	return cmd
}

func signCmd() *cobra.Command {
	var (
		keyPath string
		outPath string
		ctxStr  string
	)
	cmd := &cobra.Command{
		Use:   "sign <file>",
		Short: "Dual-sign a file with Ed25519 + SLH-DSA-SHAKE-128f over SHA-256 || SHA3-256",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--key is required"))
			}
			kRaw, err := securefile.Read(keyPath, securefile.Options{MaxBytes: 64 * 1024, RejectSymlink: true, DisallowedPerms: securefile.DisallowGroupOrWorldAccess})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var priv dompq.HybridSigPrivateKey
			if err := json.Unmarshal(kRaw, &priv); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			data, err := securefile.Read(filepath.Clean(args[0]), securefile.Options{MaxBytes: 256 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			sig, err := dompq.SignHybrid(priv, data, ctxStr)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			sigJSON, err := dompq.MarshalJSONIndent(sig)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			if outPath != "" {
				if err := atomicfile.Write(filepath.Clean(outPath), sigJSON, 0o644); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				cmd.Printf("Wrote hybrid PQ signature (key_id=%s) to %s\n", sig.KeyID, outPath)
				return nil
			}
			_, _ = cmd.OutOrStdout().Write(sigJSON)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "", "hybrid private key JSON file")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output signature JSON path (default: stdout)")
	cmd.Flags().StringVar(&ctxStr, "context", "watchman-artifact", "domain-separation context string (<=255 bytes)")
	return cmd
}

func verifyCmd() *cobra.Command {
	var (
		sigPath string
		pubPath string
	)
	cmd := &cobra.Command{
		Use:   "verify <file>",
		Short: "Verify a hybrid Ed25519 + SLH-DSA-SHAKE-128f signature strictly (AND semantics)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if sigPath == "" || pubPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--sig and --pub are required"))
			}
			pRaw, err := securefile.Read(pubPath, securefile.Options{MaxBytes: 64 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var pub dompq.HybridSigPublicKey
			if err := json.Unmarshal(pRaw, &pub); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			sRaw, err := securefile.Read(sigPath, securefile.Options{MaxBytes: 512 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var sig dompq.HybridSignature
			if err := json.Unmarshal(sRaw, &sig); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			data, err := securefile.Read(filepath.Clean(args[0]), securefile.Options{MaxBytes: 256 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := dompq.VerifyHybrid(pub, data, sig); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			cmd.Printf("VALID hybrid PQ signature: key_id=%s ed25519=OK slhdsa_shake128f=OK dual_digest=OK\n", sig.KeyID)
			return nil
		},
	}
	cmd.Flags().StringVar(&sigPath, "sig", "", "hybrid signature JSON file")
	cmd.Flags().StringVar(&pubPath, "pub", "", "hybrid public key JSON file")
	return cmd
}

func keygenKEMCmd() *cobra.Command {
	var (
		profile string
		privOut string
		pubOut  string
	)
	cmd := &cobra.Command{
		Use:   "keygen-kem",
		Short: "Generate a hybrid post-quantum HPKE KEM keypair (ML-KEM-768+X25519 or ML-KEM-1024+P-384)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if privOut == "" || pubOut == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--priv-out and --pub-out are required"))
			}
			pub, priv, err := dompq.GenerateHybridKEMKeyPair(profile)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			pubJSON, err := dompq.MarshalJSONIndent(pub)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			privJSON, err := dompq.MarshalJSONIndent(priv)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			if err := atomicfile.Write(filepath.Clean(privOut), privJSON, 0o600); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := atomicfile.Write(filepath.Clean(pubOut), pubJSON, 0o644); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cmd.Printf("Generated hybrid KEM keypair (profile=%s key_id=%s)\n  private: %s (0600)\n  public:  %s\n",
				pub.Profile, pub.KeyID, privOut, pubOut)
			return nil
		},
	}
	cmd.Flags().StringVar(&profile, "profile", dompq.KEMProfileMLKEM768X25519, "KEM suite (mlkem768-x25519-shake256-aes256gcm or mlkem1024-p384-hkdfsha384-aes256gcm)")
	cmd.Flags().StringVar(&privOut, "priv-out", "", "output private key JSON path (0600)")
	cmd.Flags().StringVar(&pubOut, "pub-out", "", "output public key JSON path")
	return cmd
}

func sealCmd() *cobra.Command {
	var (
		pubPath string
		outPath string
		ctxStr  string
	)
	cmd := &cobra.Command{
		Use:   "seal <file>",
		Short: "Encrypt a file with RFC 9180 hybrid post-quantum HPKE",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if pubPath == "" || outPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--pub and --out are required"))
			}
			pRaw, err := securefile.Read(pubPath, securefile.Options{MaxBytes: 64 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var pub dompq.HybridKEMPublicKey
			if err := json.Unmarshal(pRaw, &pub); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			pt, err := securefile.Read(filepath.Clean(args[0]), securefile.Options{MaxBytes: 128 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			env, err := dompq.Seal(pub, pt, ctxStr)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			out, err := dompq.MarshalJSONIndent(env)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			if err := atomicfile.Write(filepath.Clean(outPath), out, 0o600); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cmd.Printf("Sealed %d byte(s) with %s (key_id=%s) to %s\n", len(pt), env.Profile, env.KeyID, outPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&pubPath, "pub", "", "hybrid KEM public key JSON file")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output sealed envelope JSON path")
	cmd.Flags().StringVar(&ctxStr, "context", "watchman-evidence", "domain-separation context label")
	return cmd
}

func openCmd() *cobra.Command {
	var (
		keyPath string
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "open <sealed.json>",
		Short: "Decrypt an RFC 9180 hybrid post-quantum HPKE sealed envelope",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyPath == "" || outPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--key and --out are required"))
			}
			kRaw, err := securefile.Read(keyPath, securefile.Options{MaxBytes: 64 * 1024, RejectSymlink: true, DisallowedPerms: securefile.DisallowGroupOrWorldAccess})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var priv dompq.HybridKEMPrivateKey
			if err := json.Unmarshal(kRaw, &priv); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			eRaw, err := securefile.Read(args[0], securefile.Options{MaxBytes: 128 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var env dompq.SealedEnvelope
			if err := json.Unmarshal(eRaw, &env); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			pt, err := dompq.Open(priv, env)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			defer dompq.ClearBytes(pt)
			if err := atomicfile.Write(filepath.Clean(outPath), pt, 0o600); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cmd.Printf("Opened %d byte(s) from %s (profile=%s)\n", len(pt), args[0], env.Profile)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "", "hybrid KEM private key JSON file")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output decrypted file path (0600)")
	return cmd
}
