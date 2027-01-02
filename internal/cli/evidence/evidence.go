// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package evidence implements the `watchman evidence` CLI commands for
// recording signed action receipts, offline chain/signature verification,
// safe artifact inspection, structured forensic export, and status reporting.
package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	domev "github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// Cmd returns the "watchman evidence" command group.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "evidence",
		Short: "Record, inspect, export, and offline-verify signed security evidence",
		Long: `Manage Watchman's tamper-evident security receipts and hash-chained flight
recorder storage. Verification, inspection, and forensic export operate
strictly offline without requiring a running Watchman daemon.`,
	}
	cmd.AddCommand(
		recordCmd(),
		verifyCmd(),
		verifyRemoteCmd(),
		inspectCmd(),
		exportCmd(),
		reportCmd(),
		serveCmd(),
		merkleCmd(),
		wrapDSSECmd(),
		verifyEnvelopeCmd(),
		statusCmd(),
		sinksCmd(),
		deliveryStatusCmd(),
	)
	return cmd
}

type recordEventJSON struct {
	EventID            string           `json:"event_id"`
	AgentID            string           `json:"agent_id"`
	SessionID          string           `json:"session_id"`
	Transport          string           `json:"transport"`
	ActionCategory     string           `json:"action_category"`
	RequestedOperation string           `json:"requested_operation"`
	Target             string           `json:"target"`
	ArgsDigest         string           `json:"args_digest"`
	Verdict            decision.Verdict `json:"verdict"`
	Outcome            receipt.Outcome  `json:"outcome"`
	PolicyID           string           `json:"policy_id"`
	RuleID             string           `json:"rule_id"`
	ReasonCode         string           `json:"reason_code"`
	Reason             string           `json:"reason"`
}

func recordCmd() *cobra.Command {
	var (
		configFile  string
		storagePath string
		keyPath     string
		outPath     string
		eventJSON   string
		agentID     string
		sessionID   string
		transport   string
		category    string
		operation   string
		target      string
		verdict     string
		outcome     string
		reasonCode  string
		reason      string
		jsonOut     bool
	)

	cmd := &cobra.Command{
		Use:   "record",
		Short: "Record a signed security receipt into flight-recorder storage or a receipt file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, storagePath, keyPath, nil)
			if err != nil {
				return err
			}
			in := receipt.BuildInput{
				AgentID:            agentID,
				SessionID:          sessionID,
				Transport:          firstNonEmpty(transport, "cli"),
				ActionCategory:     receipt.ActionCategory(category),
				RequestedOperation: firstNonEmpty(operation, "record"),
				Target:             target,
				Verdict:            decision.Verdict(strings.ToUpper(strings.TrimSpace(verdict))),
				Outcome:            receipt.Outcome(strings.TrimSpace(outcome)),
				PolicyID:           cfg.CanonicalPolicyHash(),
				ReasonCode:         blockreason.Reason(strings.TrimSpace(reasonCode)),
				Reason:             reason,
			}
			if in.Verdict == "" {
				in.Verdict = decision.VerdictAllow
			}
			if eventJSON != "" {
				parsed, perr := loadEventJSONInput(eventJSON, cmd.InOrStdin())
				if perr != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, perr)
				}
				if parsed.EventID != "" {
					in.EventID = parsed.EventID
				}
				if parsed.AgentID != "" && agentID == "" {
					in.AgentID = parsed.AgentID
				}
				if parsed.SessionID != "" && sessionID == "" {
					in.SessionID = parsed.SessionID
				}
				if parsed.Transport != "" && transport == "" {
					in.Transport = parsed.Transport
				}
				if parsed.ActionCategory != "" && category == "" {
					in.ActionCategory = receipt.ActionCategory(parsed.ActionCategory)
				}
				if parsed.RequestedOperation != "" && operation == "" {
					in.RequestedOperation = parsed.RequestedOperation
				}
				if parsed.Target != "" && target == "" {
					in.Target = parsed.Target
				}
				if parsed.ArgsDigest != "" {
					in.ArgsDigest = parsed.ArgsDigest
				}
				if parsed.Verdict != "" && !cmd.Flags().Changed("verdict") {
					in.Verdict = decision.Verdict(strings.ToUpper(strings.TrimSpace(string(parsed.Verdict))))
				}
				if parsed.Outcome != "" && outcome == "" {
					in.Outcome = parsed.Outcome
				}
				if parsed.PolicyID != "" {
					in.PolicyID = parsed.PolicyID
				}
				if parsed.RuleID != "" {
					in.RuleID = parsed.RuleID
				}
				if parsed.ReasonCode != "" && reasonCode == "" {
					in.ReasonCode = blockreason.Reason(parsed.ReasonCode)
				}
				if parsed.Reason != "" && reason == "" {
					in.Reason = parsed.Reason
				}
			}

			if sc, scErr := scanner.New(cfg); scErr == nil {
				defer sc.Close()
				in.Scanner = sc
			}

			recDir := defDir
			if eff.StoragePath != "" {
				recDir = eff.StoragePath
			}
			useRecorder := outPath == "" || storagePath != "" || eff.StoragePath != ""

			var recordedEntry flightrecorder.Entry
			var rec receipt.Receipt

			if useRecorder {
				fr, oerr := flightrecorder.Open(flightrecorder.Config{
					Dir:                recDir,
					SigningKeyPath:     eff.SigningKeyPath,
					CheckpointInterval: eff.CheckpointInterval,
					SignCheckpoints:    eff.SignCheckpoints,
					MaxEntriesPerFile:  eff.MaxEntriesPerFile,
					RetentionDays:      eff.RetentionDays,
					MaxStorageBytes:    eff.MaxStorageBytes,
					FsyncPolicy:        eff.FsyncPolicy,
					Scanner:            in.Scanner,
				})
				if oerr != nil {
					return cliutil.ExitCodeError(cliutil.ExitGeneral, oerr)
				}
				defer func() { _ = fr.Close() }()
				recordedEntry, err = fr.RecordInput(cmd.Context(), in)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
				}
				rec = recordedEntry.Receipt
			} else {
				rec, err = receipt.Build(cmd.Context(), in)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				if eff.SigningKeyPath != "" {
					if serr := receipt.SignWithKeyFile(&rec, eff.SigningKeyPath); serr != nil {
						return cliutil.ExitCodeError(cliutil.ExitConfig, serr)
					}
				}
			}

			if outPath != "" {
				rb, merr := rec.CanonicalBytes()
				if merr != nil {
					return merr
				}
				cleanOut := filepath.Clean(outPath)
				if linfo, lerr := os.Lstat(cleanOut); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("refusing symlink output path %q", cleanOut))
				}
				if dir := filepath.Dir(cleanOut); dir != "" && dir != "." {
					if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
						return mkErr
					}
				}
				if werr := atomicfile.Write(cleanOut, append(rb, '\n'), 0o600); werr != nil {
					return werr
				}
			}

			if jsonOut {
				outObj := struct {
					Receipt   receipt.Receipt `json:"receipt"`
					Sequence  uint64          `json:"sequence,omitempty"`
					EntryHash string          `json:"entry_hash,omitempty"`
					OutFile   string          `json:"out_file,omitempty"`
				}{
					Receipt:   rec,
					Sequence:  recordedEntry.Sequence,
					EntryHash: recordedEntry.EntryHash,
					OutFile:   outPath,
				}
				return printIndentedJSON(cmd.OutOrStdout(), outObj)
			}
			cmd.Printf("Recorded receipt %s (verdict=%s signed=%v seq=%d)\n", rec.ReceiptID, rec.Verdict, rec.IsSigned(), recordedEntry.Sequence)
			if outPath != "" {
				cmd.Printf("  Receipt file: %s\n", filepath.Clean(outPath))
			}
			if useRecorder {
				cmd.Printf("  Storage path: %s\n", recDir)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&storagePath, "storage-path", "", "Flight-recorder storage directory override")
	cmd.Flags().StringVar(&keyPath, "key", "", "Ed25519 receipt-signing private key (.key.json)")
	cmd.Flags().StringVar(&outPath, "out", "", "Optional output path to write a standalone receipt JSON file")
	cmd.Flags().StringVar(&eventJSON, "event-json", "", "JSON event input, file path, or '-' for stdin")
	cmd.Flags().StringVar(&agentID, "agent", "", "Agent identifier")
	cmd.Flags().StringVar(&sessionID, "session", "", "Session identifier")
	cmd.Flags().StringVar(&transport, "transport", "", "Transport name (default cli)")
	cmd.Flags().StringVar(&category, "category", "", "Action category")
	cmd.Flags().StringVar(&operation, "operation", "", "Requested operation")
	cmd.Flags().StringVar(&target, "target", "", "Normalized target identifier")
	cmd.Flags().StringVar(&verdict, "verdict", string(decision.VerdictAllow), "Security verdict (ALLOW, WARN, BLOCK, REQUIRE_APPROVAL, CONTAIN, KILL_SWITCH)")
	cmd.Flags().StringVar(&outcome, "outcome", "", "Observed execution outcome (intended, allowed, blocked, executed, failed, etc.)")
	cmd.Flags().StringVar(&reasonCode, "reason-code", "", "Structured Watchman block reason code")
	cmd.Flags().StringVar(&reason, "reason", "", "Decision summary reason")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func verifyCmd() *cobra.Command {
	var (
		configFile       string
		pubKeys          []string
		requireSignature bool
		strictPerms      bool
		jsonOut          bool
	)
	cmd := &cobra.Command{
		Use:   "verify [path]",
		Short: "Independently verify receipts, segments, or an evidence directory offline",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, "", "", pubKeys)
			if err != nil {
				return err
			}
			targetPath := firstNonEmptyArg(args, firstNonEmpty(eff.StoragePath, defDir))
			trusted, err := loadTrustedKeysFromConfigAndFlags(eff, pubKeys)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			reqSig := requireSignature || eff.VerificationRequired
			res, err := domev.VerifyPath(targetPath, domev.VerifyOptions{
				TrustedPublicKeys: trusted,
				RequireSignature:  reqSig,
				StrictPermissions: strictPerms,
			})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			// Omit bulk event slice in CLI verify JSON output unless inspect is invoked; keep summary & anomalies crisp.
			summaryRes := res
			summaryRes.Events = nil
			if jsonOut {
				if merr := printIndentedJSON(cmd.OutOrStdout(), summaryRes); merr != nil {
					return merr
				}
			} else {
				cmd.Printf("Status: %s\n", res.Status)
				cmd.Printf("Target: %s (%s)\n", res.SourcePath, res.TargetKind)
				cmd.Printf("Summary: %s\n", res.Summary)
				cmd.Printf("Events: total=%d verified=%d unverified=%d invalid=%d chain_breaks=%d\n",
					res.TotalEvents, res.VerifiedEvents, res.UnverifiedEvents, res.InvalidEvents, res.ChainBreaks)
				cmd.Printf("ChainIntact=%v AuthenticityVerified=%v\n", res.ChainIntact, res.AuthenticityVerified)
				for i, a := range res.Anomalies {
					if i >= 10 {
						cmd.Printf("  ... and %d more anomaly/anomalies\n", len(res.Anomalies)-10)
						break
					}
					cmd.Printf("  - [%s] %s (%s): %s\n", a.Status, a.Kind, a.Location, a.Message)
				}
			}

			switch res.Status {
			case domev.StatusValid:
				return nil
			case domev.StatusInvalid, domev.StatusUntrusted:
				return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("evidence verification failed: %s", res.Status))
			default:
				return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf("evidence verification incomplete/unsupported: %s", res.Status))
			}
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "Trusted Ed25519 public key file path or literal (repeatable)")
	cmd.Flags().BoolVar(&requireSignature, "require-signature", false, "Fail verification if any entry is unsigned")
	cmd.Flags().BoolVar(&strictPerms, "strict-permissions", false, "Enforce strict 0600/0700 filesystem permissions on verified artifacts")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func inspectCmd() *cobra.Command {
	var (
		configFile string
		pubKeys    []string
		receiptID  string
		seqFilter  uint64
		jsonOut    bool
	)
	cmd := &cobra.Command{
		Use:   "inspect [path]",
		Short: "Inspect a signed receipt, segment, or flight-recorder directory offline",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, "", "", pubKeys)
			if err != nil {
				return err
			}
			targetPath := firstNonEmptyArg(args, firstNonEmpty(eff.StoragePath, defDir))
			trusted, err := loadTrustedKeysFromConfigAndFlags(eff, pubKeys)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			res, err := domev.VerifyPath(targetPath, domev.VerifyOptions{TrustedPublicKeys: trusted})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			if receiptID != "" || seqFilter > 0 {
				var filtered []domev.VerifiedEvent
				for _, ev := range res.Events {
					if receiptID != "" && ev.Receipt.ReceiptID != receiptID {
						continue
					}
					if seqFilter > 0 && ev.Sequence != seqFilter {
						continue
					}
					filtered = append(filtered, ev)
				}
				res.Events = filtered
			}
			if jsonOut {
				return printIndentedJSON(cmd.OutOrStdout(), res)
			}
			cmd.Printf("Status: %s | Events shown: %d (total=%d verified=%d unverified=%d invalid=%d)\n",
				res.Status, len(res.Events), res.TotalEvents, res.VerifiedEvents, res.UnverifiedEvents, res.InvalidEvents)
			for _, ev := range res.Events {
				cmd.Printf("  seq=%d id=%s verdict=%s outcome=%s auth=%s op=%q target=%q hash=%s\n",
					ev.Sequence, ev.Receipt.ReceiptID, ev.Receipt.Verdict, ev.Receipt.Outcome,
					ev.AuthenticityStatus, ev.Receipt.RequestedOperation, ev.Receipt.Target, ev.Receipt.ReceiptHash)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "Trusted Ed25519 public key file path or literal (repeatable)")
	cmd.Flags().StringVar(&receiptID, "receipt-id", "", "Filter inspected items to exact receipt_id")
	cmd.Flags().Uint64Var(&seqFilter, "seq", 0, "Filter inspected items to exact chain sequence")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func exportCmd() *cobra.Command {
	var (
		configFile    string
		storagePath   string
		pubKeys       []string
		format        string
		outputPath    string
		verdictFilter string
		fromStr       string
		toStr         string
		jsonOut       bool
	)
	cmd := &cobra.Command{
		Use:   "export [path]",
		Short: "Export verified or annotated forensic evidence reports in JSON or JSONL format",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, storagePath, "", pubKeys)
			if err != nil {
				return err
			}
			src := firstNonEmptyArg(args, firstNonEmpty(eff.StoragePath, defDir))
			outDir := firstNonEmpty(outputPath, eff.ExportDirectory)
			if outDir == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("--output (or evidence.export_directory) is required"))
			}
			trusted, err := loadTrustedKeysFromConfigAndFlags(eff, pubKeys)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var fromTime, toTime time.Time
			if fromStr != "" {
				fromTime, err = time.Parse(time.RFC3339, fromStr)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("invalid --from timestamp: %w", err))
				}
			}
			if toStr != "" {
				toTime, err = time.Parse(time.RFC3339, toStr)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("invalid --to timestamp: %w", err))
				}
			}
			var vf decision.Verdict
			if verdictFilter != "" {
				vf = decision.Verdict(strings.ToUpper(strings.TrimSpace(verdictFilter)))
				if !receipt.IsValidVerdict(vf) {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("invalid --verdict filter %q", verdictFilter))
				}
			}
			rep, written, err := domev.Export(src, domev.ExportOptions{
				Format:        format,
				OutputPath:    outDir,
				From:          fromTime,
				To:            toTime,
				VerdictFilter: vf,
				Verify: domev.VerifyOptions{
					TrustedPublicKeys: trusted,
					RequireSignature:  eff.VerificationRequired,
				},
			})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			if jsonOut {
				out := struct {
					Files  []string           `json:"files"`
					Report domev.ExportReport `json:"report"`
				}{Files: written, Report: rep}
				out.Report.Events = nil
				return printIndentedJSON(cmd.OutOrStdout(), out)
			}
			cmd.Printf("Exported evidence report (%s) to: %s\n", rep.VerificationStatus, strings.Join(written, ", "))
			cmd.Printf("Summary: %s\n", rep.VerificationSummary)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&storagePath, "storage-path", "", "Flight-recorder storage directory")
	cmd.Flags().StringVar(&format, "format", "json", "Export format: json or jsonl")
	cmd.Flags().StringVar(&outputPath, "output", "", "Destination output directory or file path")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "Trusted Ed25519 public key file path or literal")
	cmd.Flags().StringVar(&verdictFilter, "verdict", "", "Optional verdict filter")
	cmd.Flags().StringVar(&fromStr, "from", "", "Optional RFC3339 start timestamp filter")
	cmd.Flags().StringVar(&toStr, "to", "", "Optional RFC3339 end timestamp filter")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON export summary to stdout")
	return cmd
}

func statusCmd() *cobra.Command {
	var (
		configFile  string
		storagePath string
		pubKeys     []string
		jsonOut     bool
	)
	cmd := &cobra.Command{
		Use:   "status [path]",
		Short: "Report evidence subsystem configuration, key fingerprints, capacity, and integrity",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, storagePath, "", pubKeys)
			if err != nil {
				return err
			}
			dir := firstNonEmptyArg(args, firstNonEmpty(eff.StoragePath, defDir))
			trusted, err := loadTrustedKeysFromConfigAndFlags(eff, pubKeys)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			var fpList []string
			for _, k := range trusted {
				if fp, ferr := signing.Fingerprint(k); ferr == nil {
					fpList = append(fpList, fp)
				}
			}
			if eff.SigningKeyPath != "" {
				if priv, kerr := signing.LoadPrivateKeyFileForPurposeStrict(eff.SigningKeyPath, signing.PurposeReceiptSigning); kerr == nil {
					if pub, ok := priv.Public().(ed25519.PublicKey); ok {
						if fp, ferr := signing.Fingerprint(pub); ferr == nil {
							trusted = appendUniquePub(trusted, pub)
							fpList = appendUniqueStr(fpList, fp)
						}
					}
				}
			}

			verRes, err := domev.VerifyPath(dir, domev.VerifyOptions{
				TrustedPublicKeys: trusted,
				RequireSignature:  eff.VerificationRequired,
			})
			if err != nil {
				return err
			}

			var recStatus *flightrecorder.StatusSnapshot
			if stInfo, serr := os.Lstat(dir); serr == nil && stInfo.IsDir() && stInfo.Mode()&os.ModeSymlink == 0 {
				if fr, oerr := flightrecorder.Open(flightrecorder.Config{
					Dir:               dir,
					MaxEntriesPerFile: eff.MaxEntriesPerFile,
					RetentionDays:     eff.RetentionDays,
					MaxStorageBytes:   eff.MaxStorageBytes,
					FsyncPolicy:       eff.FsyncPolicy,
				}); oerr == nil {
					if snap, snErr := fr.Status(); snErr == nil {
						recStatus = &snap
					}
					_ = fr.Close()
				}
			}

			out := struct {
				Enabled                bool                           `json:"enabled"`
				StoragePath            string                         `json:"storage_path"`
				RecordingPolicy        string                         `json:"recording_policy"`
				FsyncPolicy            string                         `json:"fsync_policy"`
				FailPolicy             string                         `json:"fail_policy"`
				VerificationRequired   bool                           `json:"verification_required"`
				RetentionDays          int                            `json:"retention_days"`
				MaxStorageBytes        int64                          `json:"max_storage_bytes"`
				SigningKeyConfigured   bool                           `json:"signing_key_configured"`
				TrustedKeyFingerprints []string                       `json:"trusted_key_fingerprints,omitempty"`
				VerificationStatus     domev.Status                   `json:"verification_status"`
				ChainIntact            bool                           `json:"chain_intact"`
				AuthenticityVerified   bool                           `json:"authenticity_verified"`
				TotalEvents            int                            `json:"total_events"`
				Recorder               *flightrecorder.StatusSnapshot `json:"recorder,omitempty"`
			}{
				Enabled:                eff.Enabled,
				StoragePath:            dir,
				RecordingPolicy:        eff.RecordingPolicy,
				FsyncPolicy:            eff.FsyncPolicy,
				FailPolicy:             eff.FailPolicy,
				VerificationRequired:   eff.VerificationRequired,
				RetentionDays:          eff.RetentionDays,
				MaxStorageBytes:        eff.MaxStorageBytes,
				SigningKeyConfigured:   eff.SigningKeyPath != "",
				TrustedKeyFingerprints: fpList,
				VerificationStatus:     verRes.Status,
				ChainIntact:            verRes.ChainIntact,
				AuthenticityVerified:   verRes.AuthenticityVerified,
				TotalEvents:            verRes.TotalEvents,
				Recorder:               recStatus,
			}
			if jsonOut {
				return printIndentedJSON(cmd.OutOrStdout(), out)
			}
			cmd.Printf("Evidence enabled: %v | Path: %s\n", out.Enabled, out.StoragePath)
			cmd.Printf("Policy: recording=%s fsync=%s fail=%s verification_required=%v retention=%dd max_bytes=%d\n",
				out.RecordingPolicy, out.FsyncPolicy, out.FailPolicy, out.VerificationRequired, out.RetentionDays, out.MaxStorageBytes)
			cmd.Printf("Integrity: %s (chain_intact=%v authenticity_verified=%v total_events=%d)\n",
				out.VerificationStatus, out.ChainIntact, out.AuthenticityVerified, out.TotalEvents)
			if len(out.TrustedKeyFingerprints) > 0 {
				cmd.Printf("Trusted keys: %s\n", strings.Join(out.TrustedKeyFingerprints, ", "))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&storagePath, "storage-path", "", "Flight-recorder storage directory")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "Trusted Ed25519 public key file path or literal")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON status report")
	return cmd
}

func loadEffectiveEvidenceConfig(configFile, storageOverride, keyOverride string, pubOverrides []string) (*config.Config, config.EffectiveEvidencePolicy, string, error) {
	if configFile == "" {
		if disc, err := cliutil.DiscoverConfigPathStrict(); err == nil && disc != "" {
			configFile = disc
		}
	}
	cfg, err := cliutil.LoadConfigOrDefault(configFile)
	if err != nil {
		return nil, config.EffectiveEvidencePolicy{}, "", cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	eff := cfg.EffectiveEvidence()
	if storageOverride != "" {
		eff.StoragePath = filepath.Clean(storageOverride)
	}
	if keyOverride != "" {
		eff.SigningKeyPath = filepath.Clean(keyOverride)
	}
	if len(pubOverrides) > 0 {
		eff.TrustedPublicKeys = append(eff.TrustedPublicKeys, pubOverrides...)
	}
	homeDir, err := cliutil.ResolveHomeDir()
	if err != nil {
		homeDir = ".watchman"
	}
	defDir := filepath.Join(homeDir, "evidence")
	return cfg, eff, defDir, nil
}

func loadTrustedKeysFromConfigAndFlags(eff config.EffectiveEvidencePolicy, extra []string) ([]ed25519.PublicKey, error) {
	var sources []string
	if eff.PublicKeyPath != "" {
		sources = append(sources, eff.PublicKeyPath)
	}
	sources = append(sources, eff.TrustedPublicKeys...)
	sources = append(sources, extra...)
	return receipt.LoadTrustedPublicKeys(sources...)
}

func loadEventJSONInput(arg string, stdin io.Reader) (recordEventJSON, error) {
	var raw []byte
	var err error
	if arg == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, 1024*1024))
		if err != nil {
			return recordEventJSON{}, err
		}
	} else if trimmed := strings.TrimSpace(arg); strings.HasPrefix(trimmed, "{") {
		raw = []byte(trimmed)
	} else {
		raw, err = securefile.Read(arg, securefile.Options{
			MaxBytes:        1024 * 1024,
			DisallowedPerms: securefile.DisallowGroupOrWorldWrite,
			RejectSymlink:   true,
		})
		if err != nil {
			return recordEventJSON{}, err
		}
	}
	var obj recordEventJSON
	if err := jsonscan.DecodeStrict(bytes.TrimSpace(raw), &obj); err != nil {
		return recordEventJSON{}, err
	}
	return obj, nil
}

func printIndentedJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := io.Copy(w, &buf)
	return err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstNonEmptyArg(args []string, fallback string) string {
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	return fallback
}

func appendUniqueStr(slice []string, v string) []string {
	for _, existing := range slice {
		if existing == v {
			return slice
		}
	}
	return append(slice, v)
}

func appendUniquePub(slice []ed25519.PublicKey, k ed25519.PublicKey) []ed25519.PublicKey {
	for _, existing := range slice {
		if existing.Equal(k) {
			return slice
		}
	}
	return append(slice, k)
}
