// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domev "github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	dompq "github.com/Sourojitbanerjee/WatchmanAI/internal/pqcrypto"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/transparency"
)

func merkleCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "merkle",
		Short: "Build and verify RFC 9162 dual-hash Merkle transparency logs over evidence",
	}
	cmd.AddCommand(merkleBuildCmd(), merkleProveCmd(), merkleVerifyCmd(), merkleConsistencyCmd())
	return cmd
}

func loadLeavesFromEvidenceDir(dir string, trusted []ed25519.PublicKey, requireSig bool) ([][]byte, error) {
	res, err := domev.VerifyPath(dir, domev.VerifyOptions{
		TrustedPublicKeys: trusted,
		RequireSignature:  requireSig,
	})
	if err != nil {
		return nil, err
	}
	if res.Status == domev.StatusInvalid || res.Status == domev.StatusUntrusted {
		return nil, fmt.Errorf("refusing to build Merkle tree from %s evidence (%s)", res.Status, res.Summary)
	}
	leaves := make([][]byte, 0, len(res.Events))
	for _, ev := range res.Events {
		raw, err := json.Marshal(ev.Receipt)
		if err != nil {
			return nil, err
		}
		canon, err := domev.CanonicalizeJCS(raw)
		if err != nil {
			return nil, err
		}
		leaves = append(leaves, canon)
	}
	return leaves, nil
}

func merkleBuildCmd() *cobra.Command {
	var (
		outPath string
		edKey   string
		pqKey   string
		pubKeys []string
	)
	cmd := &cobra.Command{
		Use:   "build <evidence-dir>",
		Short: "Compute a dual-hash (SHA-256 + SHA3-256) RFC 9162 Signed Tree Head",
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
			leaves, err := loadLeavesFromEvidenceDir(args[0], trusted, false)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			sth := transparency.BuildSTH(leaves)
			if edKey != "" {
				priv, err := signing.LoadPrivateKeyFileForPurpose(edKey, signing.PurposeReceiptSigning)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				if err := sth.SignEd25519(priv); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
				}
			}
			if pqKey != "" {
				kRaw, err := securefile.Read(pqKey, securefile.Options{MaxBytes: 64 * 1024, RejectSymlink: true, DisallowedPerms: securefile.DisallowGroupOrWorldAccess})
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				var priv dompq.HybridSigPrivateKey
				if err := json.Unmarshal(kRaw, &priv); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				if err := sth.SignHybridPQ(priv); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
				}
			}
			out, err := json.MarshalIndent(sth, "", "  ")
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			out = append(out, '\n')
			if outPath != "" {
				if err := atomicfile.Write(filepath.Clean(outPath), out, 0o644); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				cmd.Printf("Wrote Signed Tree Head (tree_size=%d) to %s\n", sth.TreeSize, outPath)
				return nil
			}
			_, _ = cmd.OutOrStdout().Write(out)
			return nil
		},
	}
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output STH JSON path (default: stdout)")
	cmd.Flags().StringVar(&edKey, "ed25519-key", "", "optional Ed25519 receipt-signing private key")
	cmd.Flags().StringVar(&pqKey, "pq-key", "", "optional hybrid Ed25519+SLH-DSA private key JSON")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "trusted Ed25519 receipt public keys")
	return cmd
}

func merkleProveCmd() *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "prove <evidence-dir> <index>",
		Short: "Generate an RFC 9162 inclusion proof for a 0-based receipt index",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			idx, err := strconv.Atoi(args[1])
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("index must be an integer"))
			}
			leaves, err := loadLeavesFromEvidenceDir(args[0], nil, false)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			proof, err := transparency.GenerateInclusionProof(leaves, idx)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			out, err := json.MarshalIndent(proof, "", "  ")
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			out = append(out, '\n')
			if outPath != "" {
				if err := atomicfile.Write(filepath.Clean(outPath), out, 0o644); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				cmd.Printf("Wrote inclusion proof (index=%d, tree_size=%d) to %s\n", proof.LogIndex, proof.TreeSize, outPath)
				return nil
			}
			_, _ = cmd.OutOrStdout().Write(out)
			return nil
		},
	}
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output proof JSON path (default: stdout)")
	return cmd
}

func merkleVerifyCmd() *cobra.Command {
	var (
		leafPath string
		sthPath  string
		edPub    string
		pqPub    string
	)
	cmd := &cobra.Command{
		Use:   "verify <proof.json>",
		Short: "Verify an RFC 9162 Merkle inclusion proof against a Signed Tree Head",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if leafPath == "" || sthPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--leaf and --sth are required"))
			}
			pRaw, err := securefile.Read(args[0], securefile.Options{MaxBytes: 4 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var proof transparency.InclusionProof
			if err := json.Unmarshal(pRaw, &proof); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			sRaw, err := securefile.Read(sthPath, securefile.Options{MaxBytes: 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var sth transparency.SignedTreeHead
			if err := json.Unmarshal(sRaw, &sth); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if edPub != "" {
				pub, err := signing.LoadPublicKey(edPub)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				if err := sth.VerifyEd25519(pub); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
				}
			}
			if pqPub != "" {
				rawPub, err := securefile.Read(pqPub, securefile.Options{MaxBytes: 64 * 1024, RejectSymlink: true})
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				var hpub dompq.HybridSigPublicKey
				if err := json.Unmarshal(rawPub, &hpub); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				if err := sth.VerifyHybridPQ(hpub); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
				}
			}
			leafRaw, err := securefile.Read(leafPath, securefile.Options{MaxBytes: 4 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := transparency.VerifyInclusionProof(leafRaw, proof, sth.Root); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			cmd.Printf("VALID Merkle inclusion proof: index=%d tree_size=%d dual_hash=OK\n", proof.LogIndex, proof.TreeSize)
			return nil
		},
	}
	cmd.Flags().StringVar(&leafPath, "leaf", "", "canonical leaf JSON bytes file")
	cmd.Flags().StringVar(&sthPath, "sth", "", "Signed Tree Head JSON file")
	cmd.Flags().StringVar(&edPub, "ed25519-pub", "", "optional Ed25519 public key to verify STH signature")
	cmd.Flags().StringVar(&pqPub, "pq-pub", "", "optional hybrid PQ public key JSON to verify STH signature")
	return cmd
}

func merkleConsistencyCmd() *cobra.Command {
	var (
		oldSTHPath string
		newSTHPath string
	)
	cmd := &cobra.Command{
		Use:   "verify-consistency <proof.json>",
		Short: "Verify an RFC 9162 append-only consistency proof between two Signed Tree Heads",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if oldSTHPath == "" || newSTHPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--old-sth and --new-sth are required"))
			}
			pRaw, err := securefile.Read(args[0], securefile.Options{MaxBytes: 4 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var cp transparency.ConsistencyProof
			if err := json.Unmarshal(pRaw, &cp); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			loadSTH := func(p string) (transparency.SignedTreeHead, error) {
				b, err := securefile.Read(p, securefile.Options{MaxBytes: 1024 * 1024, RejectSymlink: true})
				if err != nil {
					return transparency.SignedTreeHead{}, err
				}
				var s transparency.SignedTreeHead
				return s, json.Unmarshal(b, &s)
			}
			oldSTH, err := loadSTH(oldSTHPath)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			newSTH, err := loadSTH(newSTHPath)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := transparency.VerifyConsistencyProof(oldSTH.Root, newSTH.Root, cp); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			cmd.Printf("VALID append-only consistency proof: old_size=%d new_size=%d\n", cp.OldSize, cp.NewSize)
			return nil
		},
	}
	cmd.Flags().StringVar(&oldSTHPath, "old-sth", "", "older Signed Tree Head JSON file")
	cmd.Flags().StringVar(&newSTHPath, "new-sth", "", "newer Signed Tree Head JSON file")
	return cmd
}
