// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// ResolveRulesDir returns the rules directory from override, $XDG_DATA_HOME/watchman/rules,
// or ~/.local/share/watchman/rules.
func ResolveRulesDir(override string) string {
	if override != "" {
		return override
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "watchman", "rules")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "watchman", "rules")
}

var (
	compiledStandardDLPNames      = buildCompiledStandardDLPNames()
	compiledStandardResponseNames = buildCompiledStandardResponseNames()
)

func buildCompiledStandardDLPNames() map[string]bool {
	m := make(map[string]bool)
	for _, p := range config.DefaultDLPPatterns() {
		if !config.IsCoreDLPPatternName(p.Name) {
			m[p.Name] = true
		}
	}
	return m
}

func buildCompiledStandardResponseNames() map[string]bool {
	core := make(map[string]struct{})
	for _, p := range config.CoreResponsePatterns() {
		core[p.Name] = struct{}{}
	}
	m := make(map[string]bool)
	for _, p := range config.DefaultResponsePatterns() {
		if _, isCore := core[p.Name]; !isCore {
			m[p.Name] = true
		}
	}
	return m
}

// MergeIntoConfig loads rule bundles from cfg.Rules.RulesDir (or ResolveRulesDir)
// and merges verified DLP and injection patterns into cfg atomically.
func MergeIntoConfig(cfg *config.Config, watchmanVersion string) *LoadResult {
	rulesDir := ResolveRulesDir(cfg.Rules.RulesDir)
	result := LoadBundles(rulesDir, LoadOptions{
		MinConfidence:        cfg.Rules.MinConfidence,
		IncludeExperimental:  cfg.Rules.IncludeExperimental,
		Disabled:             cfg.Rules.Disabled,
		TrustedKeys:          cfg.Rules.TrustedKeys,
		SkipEmbeddedKeys:     !cfg.Rules.TrustEmbeddedKeys,
		WatchmanVersion:      watchmanVersion,
		AllowUnversionedLoad: cfg.Rules.AllowUnversionedBundleLoad,
		TierKeyMapping:       buildTierKeyMapping(cfg.Rules.TrustedKeys),
	})

	if len(result.Errors) > 0 {
		return result
	}

	dlpDefaultsDisabled := cfg.DLP.IncludeDefaults != nil && !*cfg.DLP.IncludeDefaults
	responseDefaultsDisabled := cfg.ResponseScanning.IncludeDefaults != nil && !*cfg.ResponseScanning.IncludeDefaults

	var standardDLP, otherDLP []config.DLPPattern
	var standardInj, otherInj []config.ResponseScanPattern
	for _, p := range result.DLP {
		if p.Bundle == StandardBundleName {
			standardDLP = append(standardDLP, p)
		} else {
			otherDLP = append(otherDLP, p)
		}
	}
	for _, p := range result.Injection {
		if p.Bundle == StandardBundleName {
			standardInj = append(standardInj, p)
		} else {
			otherInj = append(otherInj, p)
		}
	}

	standardDLPLoaded := len(standardDLP) > 0
	standardResponseLoaded := len(standardInj) > 0

	cfg.DLP.Patterns = removeBundleDLP(cfg.DLP.Patterns)
	if dlpDefaultsDisabled {
		result.StandardDLP = StandardSourceNone
	} else if standardDLPLoaded {
		cfg.DLP.Patterns = removeStandardTierDLP(cfg.DLP.Patterns)
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, standardDLP...)
		result.StandardDLP = StandardSourceBundle
		if missing := missingStandardDLPNames(standardDLP); len(missing) > 0 {
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"bundle %q selected as the standard DLP source has no active rules for compiled standard names: %s",
				StandardBundleName, strings.Join(missing, ", ")))
		}
	} else {
		cfg.DLP.Patterns = restoreCompiledStandardDLP(cfg.DLP.Patterns)
		result.StandardDLP = StandardSourceCompiled
	}

	cfg.ResponseScanning.Patterns = removeBundleResponse(cfg.ResponseScanning.Patterns)
	if responseDefaultsDisabled {
		result.StandardResponse = StandardSourceNone
	} else if standardResponseLoaded {
		cfg.ResponseScanning.Patterns = removeStandardTierResponse(cfg.ResponseScanning.Patterns)
		cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, standardInj...)
		result.StandardResponse = StandardSourceBundle
	} else {
		cfg.ResponseScanning.Patterns = restoreCompiledStandardResponse(cfg.ResponseScanning.Patterns)
		result.StandardResponse = StandardSourceCompiled
	}

	cfg.DLP.Patterns = append(cfg.DLP.Patterns, otherDLP...)
	cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, otherInj...)
	return result
}

func removeBundlePatterns[T any](patterns []T, bundleOf func(T) string) []T {
	kept := make([]T, 0, len(patterns))
	for _, p := range patterns {
		if bundleOf(p) != "" {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

func restoreCompiledStandardPatterns[T any](
	patterns, defaults []T,
	nameOf func(T) string,
	compiledOf func(T) bool,
	compiledStandardNames map[string]bool,
) []T {
	defaultNames := make(map[string]struct{}, len(defaults))
	for _, p := range defaults {
		defaultNames[nameOf(p)] = struct{}{}
	}
	existingCompiledDefaults := make(map[string]struct{}, len(patterns))
	userOverrides := make(map[string]struct{}, len(patterns))
	for _, p := range patterns {
		if _, ok := defaultNames[nameOf(p)]; ok && compiledOf(p) {
			existingCompiledDefaults[nameOf(p)] = struct{}{}
		}
		if !compiledOf(p) {
			userOverrides[nameOf(p)] = struct{}{}
		}
	}
	restored := make([]T, 0, len(patterns)+len(compiledStandardNames))
	for _, p := range defaults {
		if _, overridden := userOverrides[nameOf(p)]; overridden {
			continue
		}
		if !compiledStandardNames[nameOf(p)] {
			if _, present := existingCompiledDefaults[nameOf(p)]; !present {
				continue
			}
		}
		restored = append(restored, p)
	}
	for _, p := range patterns {
		if _, isDefault := defaultNames[nameOf(p)]; isDefault && compiledOf(p) {
			continue
		}
		restored = append(restored, p)
	}
	return restored
}

func removeBundleDLP(patterns []config.DLPPattern) []config.DLPPattern {
	return removeBundlePatterns(patterns, func(p config.DLPPattern) string { return p.Bundle })
}

func removeBundleResponse(patterns []config.ResponseScanPattern) []config.ResponseScanPattern {
	return removeBundlePatterns(patterns, func(p config.ResponseScanPattern) string { return p.Bundle })
}

func missingStandardDLPNames(standardDLP []config.DLPPattern) []string {
	loadedNames := make(map[string]struct{}, len(standardDLP))
	for _, p := range standardDLP {
		loadedNames[p.Name] = struct{}{}
	}
	var missing []string
	for name := range compiledStandardDLPNames {
		if _, loaded := loadedNames[name]; !loaded {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	return missing
}

func restoreCompiledStandardDLP(patterns []config.DLPPattern) []config.DLPPattern {
	return restoreCompiledStandardPatterns(patterns, config.Defaults().DLP.Patterns,
		func(p config.DLPPattern) string { return p.Name },
		func(p config.DLPPattern) bool { return p.Compiled },
		compiledStandardDLPNames)
}

func restoreCompiledStandardResponse(patterns []config.ResponseScanPattern) []config.ResponseScanPattern {
	return restoreCompiledStandardPatterns(patterns, config.Defaults().ResponseScanning.Patterns,
		func(p config.ResponseScanPattern) string { return p.Name },
		func(p config.ResponseScanPattern) bool { return p.Compiled },
		compiledStandardResponseNames)
}

func removeStandardTierDLP(patterns []config.DLPPattern) []config.DLPPattern {
	kept := make([]config.DLPPattern, 0, len(patterns))
	for _, p := range patterns {
		if p.Compiled && compiledStandardDLPNames[p.Name] {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

func removeStandardTierResponse(patterns []config.ResponseScanPattern) []config.ResponseScanPattern {
	kept := make([]config.ResponseScanPattern, 0, len(patterns))
	for _, p := range patterns {
		if p.Compiled && compiledStandardResponseNames[p.Name] {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

func buildTierKeyMapping(keys []config.TrustedKey) map[string]string {
	mapping := make(map[string]string)
	for _, k := range keys {
		if k.Tier != "" {
			if existing, dup := mapping[k.Tier]; dup {
				_, _ = fmt.Fprintf(os.Stderr, "watchman: warning: duplicate tier binding for %q: key %q ignored, keeping %q\n",
					k.Tier, k.PublicKey, existing)
				continue
			}
			mapping[k.Tier] = k.PublicKey
		}
	}
	if len(mapping) == 0 {
		return nil
	}
	return mapping
}
