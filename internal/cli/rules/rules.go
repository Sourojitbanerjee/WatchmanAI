// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package rules implements `watchman rules` subcommands for verifying, inspecting,
// installing, removing, and managing external Ed25519-signed rule bundles.
package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	domrules "github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const bundleYamlFilename = "bundle.yaml"

// Cmd constructs the "watchman rules" command tree.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect, install, verify, and manage external rule bundles",
		Long: `Manage cryptographic rule bundles for Watchman detection engines.

External bundles are Ed25519-signed, strictly deny-only (no exempt_domains),
and protected against monotonic version and format-version rollback attacks.`,
	}
	cmd.AddCommand(
		rulesSchemaCmd(),
		rulesStatusCmd(),
		rulesListCmd(),
		rulesVerifyCmd(),
		rulesInstallCmd(),
		rulesRemoveCmd(),
		rulesResetFreshnessCmd(),
	)
	return cmd
}

func loadRulesConfig(configFile string, stderr io.Writer) (*config.Config, error) {
	if stderr == nil {
		stderr = io.Discard
	}
	if configFile != "" {
		cfg, err := config.Load(configFile)
		if err != nil {
			return nil, fmt.Errorf("loading config %q: %w", configFile, err)
		}
		_, _ = fmt.Fprintf(stderr, "watchman rules: using config %s\n", configFile)
		return cfg, nil
	}
	if envPath := os.Getenv("WATCHMAN_CONFIG"); envPath != "" {
		clean, err := filepath.Abs(filepath.Clean(envPath))
		if err != nil {
			return nil, fmt.Errorf("resolving WATCHMAN_CONFIG %q: %w", envPath, err)
		}
		if err := cliutil.ConfigPathIsSecure(clean); err != nil {
			return nil, fmt.Errorf("rejecting WATCHMAN_CONFIG %q: %w", clean, err)
		}
		cfg, err := config.Load(clean)
		if err != nil {
			return nil, fmt.Errorf("loading WATCHMAN_CONFIG %q: %w", clean, err)
		}
		_, _ = fmt.Fprintf(stderr, "watchman rules: using config %s\n", clean)
		return cfg, nil
	}
	discovered, err := cliutil.DiscoverConfigPathStrict()
	if err != nil {
		return nil, fmt.Errorf("discovering config: %w", err)
	}
	if discovered != "" {
		cfg, err := config.Load(discovered)
		if err != nil {
			return nil, fmt.Errorf("loading discovered config %q: %w", discovered, err)
		}
		_, _ = fmt.Fprintf(stderr, "watchman rules: using config %s\n", discovered)
		return cfg, nil
	}
	_, _ = fmt.Fprintln(stderr, "watchman rules: using built-in defaults (no config found)")
	return config.Defaults(), nil
}

func resolveEffectiveRulesDir(cfg *config.Config, override string) string {
	if override != "" {
		return override
	}
	if cfg != nil && cfg.Rules.RulesDir != "" {
		return cfg.Rules.RulesDir
	}
	return domrules.ResolveRulesDir("")
}

func trustPolicyFromConfig(cfg *config.Config) domrules.TrustPolicy {
	if cfg == nil {
		return domrules.DefaultTrustPolicy(nil)
	}
	return domrules.TrustPolicy{
		TrustedKeys:       cfg.Rules.TrustedKeys,
		TrustEmbeddedKeys: cfg.Rules.TrustEmbeddedKeys,
		AllowUnsigned:     false,
	}
}

func buildTierMapping(keys []config.TrustedKey) map[string]string {
	m := make(map[string]string)
	for _, k := range keys {
		if k.Tier != "" {
			if _, exists := m[k.Tier]; !exists {
				m[k.Tier] = k.PublicKey
			}
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func rulesStatusCmd() *cobra.Command {
	var (
		configFile string
		rulesDir   string
		jsonOut    bool
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show effective rule tiers, loaded bundles, and degraded state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRulesConfig(configFile, cmd.ErrOrStderr())
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if rulesDir != "" {
				cfg.Rules.RulesDir = rulesDir
			}
			res := domrules.MergeIntoConfig(cfg, cliutil.Version)
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					return err
				}
			} else {
				cmd.Printf("Standard DLP source:      %s (%d total rules)\n", res.StandardDLP, len(cfg.DLP.Patterns))
				cmd.Printf("Standard Response source: %s (%d total rules)\n", res.StandardResponse, len(cfg.ResponseScanning.Patterns))
				cmd.Printf("Loaded bundles:           %d\n", len(res.Loaded))
				for _, lb := range res.Loaded {
					cmd.Printf("  - %s v%s (tier=%s rules=%d)\n", lb.Name, lb.Version, lb.Tier, lb.Rules)
				}
				for _, e := range res.Errors {
					cmd.Printf("  [ERROR] %s (%s): %s\n", e.Name, e.ClassOrDefault(), e.Reason)
				}
				for _, w := range res.Warnings {
					cmd.Printf("  [WARN]  %s\n", w)
				}
			}
			if res.Degraded {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, errors.New("one or more installed rule bundles failed integrity or availability checks"))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "override rules directory")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON status")
	return cmd
}

func rulesListCmd() *cobra.Command {
	var (
		configFile string
		rulesDir   string
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List installed rule bundles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRulesConfig(configFile, cmd.ErrOrStderr())
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			dir := resolveEffectiveRulesDir(cfg, rulesDir)
			entries, err := os.ReadDir(dir)
			if err != nil {
				if os.IsNotExist(err) {
					cmd.Println("No rule bundles installed.")
					return nil
				}
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			var names []string
			for _, e := range entries {
				if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !strings.HasSuffix(e.Name(), ".bak") {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			if len(names) == 0 {
				cmd.Println("No rule bundles installed.")
				return nil
			}
			for _, name := range names {
				lf, err := domrules.ReadLockFile(filepath.Join(dir, name, "bundle.lock"))
				if err != nil {
					cmd.Printf("%s  (unreadable lockfile: %v)\n", name, err)
					continue
				}
				cmd.Printf("%s  version=%s  signer=%s\n", name, lf.InstalledVersion, lf.SignerFingerprint)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "override rules directory")
	return cmd
}

func rulesVerifyCmd() *cobra.Command {
	var (
		configFile string
		rulesDir   string
	)
	cmd := &cobra.Command{
		Use:   "verify [bundle-name]",
		Short: "Cryptographically verify installed rule bundles",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadRulesConfig(configFile, cmd.ErrOrStderr())
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			dir := resolveEffectiveRulesDir(cfg, rulesDir)
			policy := trustPolicyFromConfig(cfg)

			var targets []string
			if len(args) == 1 {
				targets = []string{args[0]}
			} else {
				entries, err := os.ReadDir(dir)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
				}
				for _, e := range entries {
					if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !strings.HasSuffix(e.Name(), ".bak") {
						targets = append(targets, e.Name())
					}
				}
				sort.Strings(targets)
			}
			if len(targets) == 0 {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("no rule bundles installed to verify"))
			}

			failed := false
			for _, name := range targets {
				bdir := filepath.Join(dir, name)
				lf, err := domrules.ReadLockFile(filepath.Join(bdir, "bundle.lock"))
				if err != nil {
					cmd.Printf("%s: FAILED (%v)\n", name, err)
					failed = true
					continue
				}
				if err := domrules.VerifyIntegrityWithPolicy(bdir, lf.Unsigned, lf.SignerFingerprint, lf.BundleSHA256, policy); err != nil {
					cmd.Printf("%s: FAILED (%v)\n", name, err)
					failed = true
					continue
				}
				cmd.Printf("%s: OK (signer=%s)\n", name, lf.SignerFingerprint)
			}
			if failed {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, errors.New("bundle signature or integrity verification failed"))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "override rules directory")
	return cmd
}

func rulesInstallCmd() *cobra.Command {
	var (
		configFile string
		rulesDir   string
		sigPath    string
		allowStale bool
	)
	cmd := &cobra.Command{
		Use:   "install <bundle-dir-or-yaml>",
		Short: "Verify, freshness-check, and atomically install a signed local rule bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadRulesConfig(configFile, cmd.ErrOrStderr())
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			destRoot := resolveEffectiveRulesDir(cfg, rulesDir)
			if destRoot == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("cannot resolve rules directory"))
			}

			srcArg := filepath.Clean(args[0])
			info, err := os.Lstat(srcArg)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			bundlePath := srcArg
			if info.IsDir() {
				bundlePath = filepath.Join(srcArg, bundleYamlFilename)
			}
			resolvedSig := sigPath
			if resolvedSig == "" {
				resolvedSig = bundlePath + signing.SigExtension
			}

			bundleBytes, err := domrules.ReadBundleFile(bundlePath)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			sigBytes, err := os.ReadFile(filepath.Clean(resolvedSig))
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("read signature %s: %w", resolvedSig, err))
			}
			rawSig, err := signing.LoadSignature(resolvedSig)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}

			policy := trustPolicyFromConfig(cfg)
			ver, err := domrules.VerifyBundleSignatureBytes(bundleBytes, rawSig, policy)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}

			bundle, err := domrules.ParseBundle(bundleBytes)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}
			if strings.HasPrefix(bundle.Name, "watchman-") && ver.Tier != domrules.TrustTierOfficial {
				return cliutil.ExitCodeError(cliutil.ExitSecurity,
					fmt.Errorf("bundle name %q is reserved for official Watchman signing keys", bundle.Name))
			}

			if err := domrules.CheckMinWatchman(bundle.MinWatchman, cliutil.Version, cfg.Rules.AllowUnversionedBundleLoad); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}

			if err := os.MkdirAll(destRoot, 0o750); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}

			now := time.Now().UTC()
			digest := sha256.Sum256(bundleBytes)
			lock := &domrules.LockFile{
				InstalledVersion:  bundle.Version,
				InstalledAt:       now.Format(time.RFC3339),
				Source:            srcArg,
				LastCheck:         now.Format(time.RFC3339),
				BundleSHA256:      hex.EncodeToString(digest[:]),
				SignerFingerprint: ver.SignerFingerprint,
				Unsigned:          false,
			}

			err = domrules.WithFreshnessLock(destRoot, func() error {
				if err := domrules.RecoverBundleTransactionsLocked(destRoot); err != nil {
					return err
				}
				state, err := domrules.LoadFreshnessStateLocked(destRoot)
				if err != nil {
					return err
				}
				if fr := domrules.CheckFormatFloor(bundle, state); !fr.OK {
					return errors.New(fr.Message)
				}
				if bundle.FormatVersion >= 2 {
					if err := domrules.CheckTierKeyBinding(bundle, ver.SignerFingerprint, buildTierMapping(cfg.Rules.TrustedKeys)); err != nil {
						return err
					}
					if err := domrules.CheckRequiredFeatures(bundle.RequiredFeatures); err != nil {
						return err
					}
					if fr := domrules.CheckFreshness(bundle, state, now, allowStale); !fr.OK {
						return errors.New(fr.Message)
					}
					domrules.RecordVersion(state, bundle.Tier, bundle.Name, bundle.MonotonicVersion)
				}
				domrules.RecordFormat(state, bundle.Name, bundle.FormatVersion)

				redo, err := domrules.NewBundleTransactionRedo(bundle.Name, bundleBytes, sigBytes, bundle, lock, state)
				if err != nil {
					return err
				}
				redoPath, err := domrules.WriteBundleTransactionRedo(destRoot, redo)
				if err != nil {
					return err
				}

				stageDir, err := os.MkdirTemp(destRoot, ".stage-")
				if err != nil {
					return err
				}
				defer func() { _ = os.RemoveAll(stageDir) }()

				if err := atomicfile.Write(filepath.Join(stageDir, bundleYamlFilename), bundleBytes, 0o600); err != nil {
					return err
				}
				if err := atomicfile.Write(filepath.Join(stageDir, bundleYamlFilename+signing.SigExtension), sigBytes, 0o644); err != nil {
					return err
				}
				if err := domrules.WriteLockFile(filepath.Join(stageDir, "bundle.lock"), lock); err != nil {
					return err
				}

				destDir := filepath.Join(destRoot, bundle.Name)
				backupDir := destDir + ".bak"
				_ = os.RemoveAll(backupDir)
				hadPrior := false
				if _, statErr := os.Stat(destDir); statErr == nil {
					hadPrior = true
					if err := os.Rename(destDir, backupDir); err != nil {
						return err
					}
				}
				if err := os.Rename(stageDir, destDir); err != nil {
					if hadPrior {
						_ = os.Rename(backupDir, destDir)
					}
					return err
				}
				if err := domrules.SaveFreshnessState(destRoot, state); err != nil {
					return err
				}
				if hadPrior {
					_ = os.RemoveAll(backupDir)
				}
				return domrules.RemoveBundleTransactionRedo(redoPath)
			})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, err)
			}

			cmd.Printf("Installed bundle %s v%s (%d rules, tier=%s, signer=%s)\n",
				bundle.Name, bundle.Version, len(bundle.Rules), ver.Tier, ver.SignerFingerprint)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "override destination rules directory")
	cmd.Flags().StringVar(&sigPath, "sig", "", "detached Ed25519 signature path (default <bundle>.sig)")
	cmd.Flags().BoolVar(&allowStale, "allow-stale", false, "allow installing an expired v2 bundle")
	return cmd
}

func rulesRemoveCmd() *cobra.Command {
	var (
		configFile string
		rulesDir   string
	)
	cmd := &cobra.Command{
		Use:   "remove <bundle-name>",
		Short: "Remove an installed rule bundle (preserving rollback floor state)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := domrules.ValidateBundleName(args[0]); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			cfg, err := loadRulesConfig(configFile, cmd.ErrOrStderr())
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			dir := resolveEffectiveRulesDir(cfg, rulesDir)
			target := filepath.Join(dir, args[0])
			if _, err := os.Lstat(target); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("bundle %q not found: %w", args[0], err))
			}
			if err := os.RemoveAll(target); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			cmd.Printf("Removed bundle %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "override rules directory")
	return cmd
}

func rulesResetFreshnessCmd() *cobra.Command {
	var (
		configFile string
		rulesDir   string
	)
	cmd := &cobra.Command{
		Use:   "reset-freshness",
		Short: "Re-seed rollback floor state from currently installed bundles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRulesConfig(configFile, cmd.ErrOrStderr())
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			dir := resolveEffectiveRulesDir(cfg, rulesDir)
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			if err := domrules.ResetFreshnessStateFromInstalledBundles(dir); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			cmd.Printf("Freshness state re-seeded in %s\n", dir)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "override rules directory")
	return cmd
}
