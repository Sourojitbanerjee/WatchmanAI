// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package diag implements Watchman configuration validation, URL check,
// and built-in security scanner self-test commands.
package diag

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// ErrURLBlocked is returned when watchman check --url blocks a URL.
var ErrURLBlocked = errors.New("url blocked")

type urlScanReport struct {
	URL     string  `json:"url"`
	Allowed bool    `json:"allowed"`
	Scanner string  `json:"scanner"`
	Reason  string  `json:"reason,omitempty"`
	Hint    string  `json:"hint,omitempty"`
	Score   float64 `json:"score"`
}

type checkReport struct {
	Valid               bool             `json:"valid"`
	ConfigSource        string           `json:"config_source"`
	Mode                string           `json:"mode"`
	Enforce             bool             `json:"enforce"`
	Listen              string           `json:"listen"`
	APIAllowlistCount   int              `json:"api_allowlist_count"`
	BlocklistCount      int              `json:"blocklist_count"`
	DLPPatternCount     int              `json:"dlp_pattern_count"`
	EntropyThreshold    float64          `json:"entropy_threshold"`
	MaxURLLength        int              `json:"max_url_length"`
	RawHash             string           `json:"raw_hash"`
	CanonicalPolicyHash string           `json:"canonical_policy_hash"`
	Warnings            []config.Warning `json:"warnings,omitempty"`
	Advisories          []string         `json:"advisories,omitempty"`
	URLScan             *urlScanReport   `json:"url_scan,omitempty"`
}

// CheckCmd returns the "watchman check" command.
func CheckCmd() *cobra.Command {
	var configFile string
	var scanURL string
	var jsonOut bool
	var resolveRuntimeCredentials bool

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Validate a Watchman configuration file and optionally scan a URL",
		Long: `Validate a Watchman configuration file, report policy hashes, surface
warnings and advisories, and optionally evaluate a URL through the detection engine.

Examples:
  watchman check --config watchman.yaml
  watchman check --config - < watchman.yaml
  watchman check --config watchman.yaml --url https://example.com
  watchman check --url https://pastebin.com/raw/abc123
  watchman check --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var cfg *config.Config
			var err error
			source := "defaults"

			if configFile != "" {
				source = configFile
				if resolveRuntimeCredentials {
					cfg, err = config.LoadForRuntime(configFile)
				} else {
					cfg, err = config.Load(configFile)
				}
				if err != nil {
					cmd.PrintErrf("Config validation FAILED: %v\n", err)
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			} else {
				cfg = config.Defaults()
			}

			warnings, valErr := cfg.ValidateWithWarnings()
			if valErr != nil {
				cmd.PrintErrf("Config validation FAILED: %v\n", valErr)
				return cliutil.ExitCodeError(cliutil.ExitConfig, valErr)
			}
			advisories := checkAdvisories(cfg)

			report := checkReport{
				Valid:               true,
				ConfigSource:        source,
				Mode:                cfg.Mode,
				Enforce:             cfg.EnforceEnabled(),
				Listen:              cfg.FetchProxy.Listen,
				APIAllowlistCount:   len(cfg.APIAllowlist),
				BlocklistCount:      len(cfg.FetchProxy.Monitoring.Blocklist),
				DLPPatternCount:     len(cfg.DLP.Patterns),
				EntropyThreshold:    cfg.FetchProxy.Monitoring.EntropyThreshold,
				MaxURLLength:        cfg.FetchProxy.Monitoring.MaxURLLength,
				RawHash:             cfg.Hash(),
				CanonicalPolicyHash: cfg.CanonicalPolicyHash(),
				Warnings:            warnings,
				Advisories:          advisories,
			}

			var blockedErr error
			if scanURL != "" {
				bundleResult := rules.MergeIntoConfig(cfg, cliutil.Version)
				for _, e := range bundleResult.Errors {
					cmd.PrintErrf("watchman: warning: bundle %s: %s\n", e.Name, e.Reason)
				}
				for _, w := range bundleResult.Warnings {
					cmd.PrintErrf("watchman: %s\n", w)
				}
				if strictErr := rules.StrictIntegrityError(cfg, bundleResult); strictErr != nil {
					cmd.PrintErrf("Rule bundle verification FAILED: %v\n", strictErr)
					return cliutil.ExitCodeError(cliutil.ExitConfig, strictErr)
				}
				report.DLPPatternCount = len(cfg.DLP.Patterns)
				sc, err := scanner.New(cfg)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("create scanner: %w", err))
				}
				defer sc.Close()

				res := sc.Scan(cmd.Context(), scanURL)
				report.URLScan = &urlScanReport{
					URL:     redact.URL(scanURL),
					Allowed: res.Allowed,
					Scanner: res.Scanner,
					Reason:  res.Reason,
					Hint:    res.Hint,
					Score:   res.Score,
				}
				if !res.Allowed {
					blockedErr = cliutil.ExitCodeError(cliutil.ExitSecurity, ErrURLBlocked)
				}
			}

			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(report); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				return blockedErr
			}

			if configFile != "" {
				cmd.Println("Config validation: OK")
			} else {
				cmd.Println("Config validation: OK (using built-in defaults; no --config specified)")
			}
			cmd.Printf("  Mode:                  %s\n", report.Mode)
			cmd.Printf("  Enforce:               %t\n", report.Enforce)
			cmd.Printf("  Listen:                %s\n", report.Listen)
			cmd.Printf("  API allowlist:         %d patterns\n", report.APIAllowlistCount)
			cmd.Printf("  Blocklist:             %d patterns\n", report.BlocklistCount)
			cmd.Printf("  DLP patterns:          %d rules\n", report.DLPPatternCount)
			cmd.Printf("  Entropy threshold:     %.1f bits\n", report.EntropyThreshold)
			cmd.Printf("  Max URL length:        %d bytes\n", report.MaxURLLength)
			cmd.Printf("  Raw config hash:       %s\n", report.RawHash)
			cmd.Printf("  Canonical policy hash: %s\n", report.CanonicalPolicyHash)

			for _, w := range warnings {
				cmd.Printf("\n  [WARNING] %s: %s\n", w.Field, w.Message)
			}
			for _, adv := range advisories {
				cmd.Printf("\n  [ADVISORY] %s\n", adv)
			}
			if report.URLScan != nil {
				cmd.Printf("\nScanning URL: %s\n", report.URLScan.URL)
				if report.URLScan.Allowed {
					cmd.Println("  Result:  ALLOWED")
				} else {
					cmd.Println("  Result:  BLOCKED")
					cmd.Printf("  Scanner: %s\n", report.URLScan.Scanner)
					cmd.Printf("  Reason:  %s\n", report.URLScan.Reason)
					if report.URLScan.Hint != "" {
						cmd.Printf("  Hint:    %s\n", report.URLScan.Hint)
					}
				}
				cmd.Printf("  Score:   %.2f\n", report.URLScan.Score)
			}

			return blockedErr
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "path to Watchman YAML config file (or '-' for stdin)")
	cmd.Flags().StringVar(&scanURL, "url", "", "URL to scan through the configured Watchman detection engine")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output validation report as JSON")
	cmd.Flags().BoolVar(&resolveRuntimeCredentials, "resolve-runtime-credentials", false, "read and verify referenced runtime credential files")

	return cmd
}

func checkAdvisories(cfg *config.Config) []string {
	var out []string
	if cfg.Mode == config.ModeStrict && len(cfg.APIAllowlist) == 0 {
		out = append(out, "mode is strict with an empty api_allowlist; all outbound HTTP/proxy destinations will be denied once runtime proxy enforcement is active")
	}
	if cfg.SSRF.AllowPrivateIPs {
		out = append(out, "ssrf.allow_private_ips is true; private network targets will not be blocked by default SSRF checks")
	}
	if cfg.KillSwitch.APITokenFile != "" && !cfg.KillSwitchTokenResolvedForDiagnostic() {
		out = append(out, fmt.Sprintf("kill_switch.api_token_file (%s) was not opened; pass --resolve-runtime-credentials to verify file access and permissions", cfg.KillSwitch.APITokenFile))
	}
	return out
}
