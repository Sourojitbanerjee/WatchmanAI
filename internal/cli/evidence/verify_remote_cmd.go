// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domev "github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
)

type verifyRemoteReport struct {
	RemoteError         string                   `json:"remote_error,omitempty"`
	RemoteRecordsSource string                   `json:"remote_records_source,omitempty"`
	Result              domev.RemoteVerifyResult `json:"result"`
}

func verifyRemoteCmd() *cobra.Command {
	var (
		configFile        string
		evidenceDir       string
		remoteDir         string
		remoteEndpoint    string
		remoteConfig      string
		sinkName          string
		tokenFile         string
		caFile            string
		pubKeys           []string
		strictPerms       bool
		requireSignature  bool
		requireCheckpoint bool
		jsonOut           bool
		format            string
		allowPrivate      bool
		allowInsecure     bool
		timeoutSeconds    int
	)
	cmd := &cobra.Command{
		Use:   "verify-remote [path]",
		Short: "Compare local evidence with independently preserved remote records",
		Long: `Verify the local flight-recorder chain offline, validate remote-preserved
records and checkpoint anchors, and compare sequence numbers and hashes.

A remote acknowledgement or a successful HTTP response is never treated as
proof of authenticity. Only Ed25519 signatures bound to trusted receipt-signing
keys are. The command never creates queue directories, never writes evidence,
and never repairs local or remote data.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.EqualFold(strings.TrimSpace(format), "json") {
				jsonOut = true
			}
			_, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, "", "", pubKeys)
			if err != nil {
				return err
			}
			trusted, err := loadTrustedKeysFromConfigAndFlags(eff, pubKeys)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			targetPath := firstNonEmpty(evidenceDir, firstNonEmptyArg(args, ""))
			if targetPath == "" {
				targetPath = firstNonEmpty(eff.StoragePath, defDir)
			}
			if targetPath == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("evidence path is required"))
			}
			if remoteDir != "" && remoteEndpoint != "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("use either --remote-dir or --remote-endpoint, not both"))
			}
			if remoteDir == "" && remoteEndpoint == "" {
				if strings.TrimSpace(sinkName) == "" || strings.TrimSpace(remoteConfig) == "" {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("one of --remote-dir, --remote-endpoint, or --remote-config with --sink is required"))
				}
			}

			report := verifyRemoteReport{}
			var records []sink.Record
			available := false
			integrityFailure := false
			if remoteDir != "" {
				loaded, lerr := remote.LoadRecordsPath(remoteDir, 0)
				if lerr != nil {
					report.RemoteError = lerr.Error()
					integrityFailure = errors.Is(lerr, remote.ErrInvalidRecords)
				} else {
					records = loaded
					available = true
					report.RemoteRecordsSource = remoteDir
				}
			} else {
				ep, token, eerr := buildVerifyEndpoint(remoteConfig, remoteEndpoint, sinkName, tokenFile, caFile, allowPrivate, allowInsecure, timeoutSeconds)
				if eerr != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, eerr)
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds)*time.Second)
				fetched, ferr := remote.FetchRecords(ctx, remote.FetchConfig{Endpoint: ep, BearerToken: token})
				cancel()
				if ferr != nil {
					report.RemoteError = ferr.Error()
					integrityFailure = errors.Is(ferr, remote.ErrInvalidRecords)
				} else {
					records = fetched
					available = true
					report.RemoteRecordsSource = remote.MaskEndpointURL(remoteEndpoint)
				}
			}

			res, verr := domev.VerifyRemote(targetPath, domev.RemoteVerifyOptions{
				Verify: domev.VerifyOptions{
					TrustedPublicKeys: trusted,
					RequireSignature:  requireSignature || eff.VerificationRequired,
					StrictPermissions: strictPerms,
				},
				RemoteRecords:          records,
				RemoteAvailable:        available,
				RequireCheckpoint:      requireCheckpoint,
				RemoteIntegrityFailure: integrityFailure,
			})
			if verr != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, verr)
			}
			report.Result = res

			if jsonOut {
				if merr := printIndentedJSON(cmd.OutOrStdout(), report); merr != nil {
					return merr
				}
			} else {
				cmd.Printf("Status: %s (local=%s remote=%s)\n", res.Status, res.LocalStatus, res.RemoteStatus)
				cmd.Printf("Evidence: %s\n", res.EvidencePath)
				cmd.Printf("Remote: available=%v records=%d entries=%d checkpoints=%d\n",
					res.RemoteAvailable, res.RemoteRecordCount, res.RemoteEntryRecords, res.RemoteCheckpointRecords)
				cmd.Printf("Comparison: matched=%d missing_remote=%d missing_local=%d rewrite=%v rollback=%v tampered=%v\n",
					res.MatchedSequences, len(res.MissingRemote), len(res.MissingLocal),
					res.RewriteDetected, res.RollbackDetected, res.RemoteTampered)
				cmd.Printf("Authenticity: local=%v remote=%v (verified=%d unsigned=%d invalid=%d untrusted=%d)\n",
					res.LocalAuthenticityVerified, res.RemoteAuthenticityVerified,
					res.RemoteVerifiedEvents, res.RemoteUnsignedEvents, res.RemoteInvalidRecords, res.RemoteUntrustedRecords)
				cmd.Printf("Checkpoints: verified=%d missing=%d invalid=%d\n",
					res.CheckpointsVerified, res.CheckpointsMissing, res.CheckpointsInvalid)
				if report.RemoteError != "" {
					cmd.Printf("Remote retrieval error: %s\n", report.RemoteError)
				}
				for i, a := range res.Anomalies {
					if i >= 10 {
						cmd.Printf("  ... and %d more anomaly/anomalies\n", len(res.Anomalies)-10)
						break
					}
					loc := a.Location
					if a.Sequence > 0 {
						loc = fmt.Sprintf("seq=%d", a.Sequence)
					}
					cmd.Printf("  - [%s] %s (%s): %s\n", a.Status, a.Kind, loc, a.Message)
				}
			}

			switch res.Status {
			case domev.StatusValid:
				return nil
			case domev.StatusInvalid, domev.StatusUntrusted:
				return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("remote evidence verification failed: %s", res.Status))
			default:
				return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf("remote evidence verification incomplete/unsupported: %s", res.Status))
			}
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path (trusted keys and evidence settings)")
	cmd.Flags().StringVar(&evidenceDir, "evidence-dir", "", "Local evidence directory, segment, or receipt")
	cmd.Flags().StringVar(&remoteDir, "remote-dir", "", "Offline directory or file of remote envelope records (JSONL or JSON)")
	cmd.Flags().StringVar(&remoteEndpoint, "remote-endpoint", "", "HTTPS endpoint that returns preserved envelope records")
	cmd.Flags().StringVar(&remoteConfig, "remote-config", "", "Watchman config file used to resolve sink URL and token file")
	cmd.Flags().StringVar(&sinkName, "sink", "", "Sink name in --remote-config to reuse URL and token")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "Bearer token file for --remote-endpoint")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "PEM CA bundle for a private remote endpoint")
	cmd.Flags().StringSliceVar(&pubKeys, "trusted-public-key", nil, "Trusted Ed25519 public key file path or literal (repeatable)")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "Alias of --trusted-public-key")
	cmd.Flags().BoolVar(&strictPerms, "strict-permissions", false, "Enforce strict 0600/0700 permissions on local artifacts")
	cmd.Flags().BoolVar(&requireSignature, "require-signature", false, "Fail when local entries are unsigned")
	cmd.Flags().BoolVar(&requireCheckpoint, "require-checkpoint", false, "Require at least one verified remote checkpoint")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	cmd.Flags().StringVar(&format, "format", "", "Output format (json)")
	cmd.Flags().BoolVar(&allowPrivate, "allow-private-networks", false, "Permit loopback/private remote endpoints (explicit opt-in)")
	cmd.Flags().BoolVar(&allowInsecure, "allow-insecure-http", false, "Permit plain HTTP remote endpoints (explicit opt-in)")
	cmd.Flags().IntVar(&timeoutSeconds, "timeout", 30, "Remote retrieval timeout in seconds")
	return cmd
}

// buildVerifyEndpoint resolves the retrieval endpoint and bearer token without
// ever placing credentials in the URL.
func buildVerifyEndpoint(configPath, endpointURL, sinkName, tokenFile, caFile string, allowPrivate, allowInsecure bool, timeoutSeconds int) (*remote.Endpoint, string, error) {
	cfg, err := loadConfigForRemote(configPath)
	if err != nil {
		return nil, "", err
	}
	rc := cfg.Evidence.Remote
	if endpointURL == "" && sinkName != "" {
		for _, s := range rc.Sinks {
			if s.Name == sinkName {
				endpointURL = s.URL
				if tokenFile == "" {
					tokenFile = s.TokenFile
				}
				break
			}
		}
		if endpointURL == "" {
			return nil, "", fmt.Errorf("sink %q not found in %s", sinkName, configPath)
		}
	}
	if endpointURL == "" {
		return nil, "", fmt.Errorf("remote endpoint is required")
	}
	if caFile == "" {
		caFile = rc.CAFile
	}
	token, terr := remote.LoadBearerToken(tokenFile)
	if terr != nil {
		return nil, "", terr
	}
	pool, perr := remote.LoadCAFile(caFile)
	if perr != nil {
		return nil, "", perr
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 30
	}
	ep, eerr := remote.NewEndpoint(remote.EndpointConfig{
		URL:                  endpointURL,
		AllowInsecureHTTP:    allowInsecure || rc.AllowInsecureHTTP,
		AllowPrivateNetworks: allowPrivate || rc.AllowPrivateNetworks,
		Timeout:              time.Duration(timeoutSeconds) * time.Second,
		RootCAs:              pool,
	})
	if eerr != nil {
		return nil, "", eerr
	}
	return ep, token, nil
}
