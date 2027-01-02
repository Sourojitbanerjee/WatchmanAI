// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domev "github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func wrapDSSECmd() *cobra.Command {
	var (
		keyPath string
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "wrap-dsse <receipt.json>",
		Short: "Wrap a Watchman v2 receipt in an RFC 8785 JCS DSSE v1 / in-toto Statement v1 envelope",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--key is required"))
			}
			priv, err := signing.LoadPrivateKeyFileForPurpose(keyPath, signing.PurposeReceiptSigning)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			raw, err := securefile.Read(args[0], securefile.Options{MaxBytes: 4 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			r, err := receipt.DecodeStrict(raw)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			env, err := domev.WrapReceiptDSSE(r, priv)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			encoded, err := json.MarshalIndent(env, "", "  ")
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			encoded = append(encoded, '\n')
			if outPath != "" {
				if err := atomicfile.Write(filepath.Clean(outPath), encoded, 0o644); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				cmd.Printf("Wrote DSSE/in-toto envelope to %s\n", outPath)
				return nil
			}
			_, _ = cmd.OutOrStdout().Write(encoded)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "", "Ed25519 receipt-signing private key file")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output envelope file (default: stdout)")
	return cmd
}

func verifyEnvelopeCmd() *cobra.Command {
	var (
		pubKeys []string
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:   "verify-envelope <envelope.json>",
		Short: "Verify a DSSE v1 / in-toto Statement v1 Watchman receipt envelope offline",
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
			if len(trusted) == 0 {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("at least one --pub key is required"))
			}
			raw, err := securefile.Read(args[0], securefile.Options{MaxBytes: 4 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var env domev.DSSEEnvelope
			if err := json.Unmarshal(raw, &env); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			stmt, keyID, err := domev.VerifyDSSEEnvelope(env, trusted)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			if jsonOut {
				return printIndentedJSON(cmd.OutOrStdout(), map[string]any{
					"status":         "VALID",
					"keyid":          keyID,
					"predicate_type": stmt.PredicateType,
					"receipt_id":     stmt.Predicate.ReceiptID,
					"verdict":        stmt.Predicate.Verdict,
					"outcome":        stmt.Predicate.Outcome,
				})
			}
			cmd.Printf("VALID envelope: keyid=%s receipt_id=%s verdict=%s outcome=%s\n",
				keyID, stmt.Predicate.ReceiptID, stmt.Predicate.Verdict, stmt.Predicate.Outcome)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "trusted Ed25519 public key file(s) or literals")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit JSON verification summary")
	return cmd
}

func reportCmd() *cobra.Command {
	var (
		configFile  string
		storagePath string
		outPath     string
		pubKeys     []string
		requireSig  bool
	)
	cmd := &cobra.Command{
		Use:   "report [path]",
		Short: "Generate a self-contained offline HTML forensic report from an evidence directory",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, storagePath, "", pubKeys)
			if err != nil {
				return err
			}
			src := firstNonEmptyArg(args, firstNonEmpty(eff.StoragePath, defDir))
			if strings.TrimSpace(outPath) == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--out <report.html> is required"))
			}
			trusted, err := loadTrustedKeysFromConfigAndFlags(eff, pubKeys)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			res, err := domev.VerifyPath(src, domev.VerifyOptions{
				TrustedPublicKeys: trusted,
				RequireSignature:  requireSig || eff.VerificationRequired,
			})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			rep := domev.BuildExportReport(res, domev.ExportOptions{})
			htmlDoc := domev.RenderHTMLReport(rep)
			if err := atomicfile.Write(filepath.Clean(outPath), []byte(htmlDoc), 0o600); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("write HTML report: %w", err))
			}
			if _, err := os.Stat(outPath); err == nil {
				cmd.Printf("Wrote self-contained HTML report (%s, %d event(s)) to %s\n",
					rep.VerificationStatus, rep.TotalEvents, outPath)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&storagePath, "storage-path", "", "Flight-recorder storage directory")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "destination HTML report path")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "trusted Ed25519 public key file(s) or literals")
	cmd.Flags().BoolVar(&requireSig, "require-signature", false, "require valid Ed25519 signatures")
	return cmd
}
