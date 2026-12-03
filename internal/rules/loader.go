// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

var confidenceRank = map[string]int{
	confidenceHigh:   3,
	confidenceMedium: 2,
	confidenceLow:    1,
}

const (
	reservedBundlePrefix = "watchman-"
	StandardBundleName   = "watchman-standard"
)

var errBundleFileTooLarge = errors.New("bundle file exceeds maximum size")

// LoadOptions configures rule bundle loading, verification, and filtering.
type LoadOptions struct {
	MinConfidence        string
	IncludeExperimental  bool
	Disabled             []string
	TrustedKeys          []config.TrustedKey
	SkipEmbeddedKeys     bool
	AllowUnsigned        bool
	WatchmanVersion      string
	AllowUnversionedLoad bool
	AllowStale           bool
	TierKeyMapping       map[string]string
	saveFreshnessState   func(string, *FreshnessState) error
	definitions          []ruleTypeDefinition
}

type StandardSource string

const (
	StandardSourceBundle   StandardSource = "bundle"
	StandardSourceCompiled StandardSource = "compiled"
	StandardSourceNone     StandardSource = "none"
)

// LoadResult summarizes loaded bundle rules and any integrity or availability issues.
type LoadResult struct {
	DLP              []config.DLPPattern
	Injection        []config.ResponseScanPattern
	ToolPoison       []CompiledToolPoisonRule
	Errors           []BundleError
	Loaded           []LoadedBundle
	Degraded         bool
	Warnings         []string
	StandardDLP      StandardSource
	StandardResponse StandardSource
}

// CompiledToolPoisonRule describes a loaded MCP tool poisoning detector rule.
type CompiledToolPoisonRule struct {
	Name          string
	RuleID        string
	Re            *regexp.Regexp
	ScanField     string
	Bundle        string
	BundleVersion string
}

// BundleError records a bundle verification, compatibility, or load failure.
type BundleError struct {
	Name     string
	Reason   string
	Class    BundleErrorClass
	Official bool
}

type BundleErrorClass string

const (
	BundleErrorClassAvailability BundleErrorClass = "availability"
	BundleErrorClassIntegrity    BundleErrorClass = "integrity"
)

// LoadedBundle summarizes metadata for a successfully loaded bundle.
type LoadedBundle struct {
	Name                  string
	Version               string
	TestedThroughWatchman string
	Tier                  string
	MonotonicVersion      uint64
	Source                string
	Rules                 int
	DLP                   int
	Injection             int
	ToolPoison            int
	Unsigned              bool
	Expired               bool
}

type loadRuleFunc func(ctx *bundleExecCtx, bundle *Bundle, rule *Rule, patternName, namespacedID string, loaded *LoadedBundle) error

// IntegrityErrors returns failures indicative of integrity/signature/rollback problems.
func (r *LoadResult) IntegrityErrors() []BundleError {
	if r == nil {
		return nil
	}
	return r.errorsByClass(BundleErrorClassIntegrity)
}

// AvailabilityErrors returns operational/compatibility availability errors.
func (r *LoadResult) AvailabilityErrors() []BundleError {
	if r == nil {
		return nil
	}
	return r.errorsByClass(BundleErrorClassAvailability)
}

func (r *LoadResult) errorsByClass(class BundleErrorClass) []BundleError {
	var out []BundleError
	for _, err := range r.Errors {
		if err.ClassOrDefault() == class {
			out = append(out, err)
		}
	}
	return out
}

// ClassOrDefault returns e.Class or fails closed as BundleErrorClassIntegrity.
func (e BundleError) ClassOrDefault() BundleErrorClass {
	switch e.Class {
	case BundleErrorClassAvailability, BundleErrorClassIntegrity:
		return e.Class
	default:
		return BundleErrorClassIntegrity
	}
}

// DegradedBundleNames returns sorted unique names of failed bundles or state stores.
func (r *LoadResult) DegradedBundleNames() []string {
	if r == nil || len(r.Errors) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(r.Errors))
	for _, err := range r.Errors {
		if err.Name != "" {
			seen[err.Name] = struct{}{}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// LoadBundles loads, cryptographically verifies, checks freshness for, and compiles
// all rule bundles installed in rulesDir.
func LoadBundles(rulesDir string, opts LoadOptions) *LoadResult {
	result := &LoadResult{}
	if rulesDir == "" {
		return result
	}
	if _, err := os.ReadDir(rulesDir); err != nil {
		if os.IsNotExist(err) {
			return result
		}
		result.Errors = append(result.Errors, BundleError{Name: rulesDir, Reason: fmt.Sprintf("reading rules directory: %v", err), Class: BundleErrorClassAvailability})
		return result
	}

	minRank := confidenceRank[opts.MinConfidence]
	now := time.Now()
	freshnessState := &FreshnessState{HighestSeen: make(map[string]uint64)}

	lockErr := WithFreshnessLock(rulesDir, func() error {
		if err := RecoverBundleTransactionsLocked(rulesDir); err != nil {
			result.Errors = append(result.Errors, BundleError{Name: watchmanStateDir + "/rules-transactions", Reason: err.Error(), Class: BundleErrorClassIntegrity})
			result.Degraded = true
			return nil
		}
		entries, err := os.ReadDir(rulesDir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			result.Errors = append(result.Errors, BundleError{Name: rulesDir, Reason: fmt.Sprintf("reading rules directory: %v", err), Class: BundleErrorClassAvailability})
			return nil
		}
		var dirs []os.DirEntry
		for _, entry := range entries {
			if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") && !strings.HasSuffix(entry.Name(), ".bak") {
				dirs = append(dirs, entry)
			}
		}
		sort.Slice(dirs, func(i, j int) bool { return dirs[i].Name() < dirs[j].Name() })

		var loadErr error
		freshnessState, loadErr = LoadFreshnessStateLocked(rulesDir)
		if loadErr != nil {
			result.Errors = append(result.Errors, BundleError{Name: freshnessFilename, Reason: loadErr.Error(), Class: BundleErrorClassIntegrity})
			result.Degraded = true
			return nil
		}

		bctx := &bundleExecCtx{
			MinRank:        minRank,
			Result:         result,
			FreshnessState: freshnessState,
			Now:            now,
			Definitions:    opts.definitions,
		}
		for _, d := range dirs {
			bundleDir := filepath.Join(rulesDir, d.Name())
			loadOneBundle(bundleDir, d.Name(), opts, bctx)
		}

		saveFreshness := opts.saveFreshnessState
		if saveFreshness == nil {
			saveFreshness = SaveFreshnessState
		}
		for _, lb := range result.Loaded {
			if lb.MonotonicVersion > 0 {
				persistLoadedFreshness(rulesDir, freshnessState, result, saveFreshness)
				break
			}
		}
		return nil
	})
	if lockErr != nil {
		result.Errors = append(result.Errors, BundleError{Name: freshnessFilename, Reason: fmt.Sprintf("freshness lock: %v", lockErr), Class: BundleErrorClassAvailability})
		result.Degraded = true
	}
	if len(result.Errors) > 0 {
		result.Degraded = true
	}
	for _, be := range result.Errors {
		if be.Official {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("DEGRADED: standard pack %q failed to load: %s — running core-only", be.Name, be.Reason))
			break
		}
	}
	return result
}

func persistLoadedFreshness(rulesDir string, state *FreshnessState, result *LoadResult, save func(string, *FreshnessState) error) {
	if err := save(rulesDir, state); err != nil {
		result.Errors = append(result.Errors, BundleError{
			Name:   freshnessFilename,
			Reason: fmt.Sprintf("saving freshness state: %v", err),
			Class:  BundleErrorClassIntegrity,
		})
		result.Degraded = true
		result.DLP = nil
		result.Injection = nil
		result.ToolPoison = nil
	}
}

type bundleExecCtx struct {
	MinRank        int
	Result         *LoadResult
	FreshnessState *FreshnessState
	Now            time.Time
	Definitions    []ruleTypeDefinition
}

func cloneFreshnessState(state *FreshnessState) *FreshnessState {
	cloned := &FreshnessState{
		HighestSeen: make(map[string]uint64),
		FormatFloor: make(map[string]int),
	}
	if state == nil {
		return cloned
	}
	cloned.Context = state.Context
	cloned.Digest = state.Digest
	for k, v := range state.HighestSeen {
		cloned.HighestSeen[k] = v
	}
	for k, v := range state.FormatFloor {
		cloned.FormatFloor[k] = v
	}
	return cloned
}

func (ctx *bundleExecCtx) ruleTypeDefinitionFor(ruleType string) (ruleTypeDefinition, bool) {
	if ctx.Definitions == nil {
		return ruleTypeDefinitionFor(ruleType)
	}
	for _, d := range ctx.Definitions {
		if d.ID == ruleType {
			return d, true
		}
	}
	return ruleTypeDefinition{}, false
}

func loadOneBundle(bundleDir, dirName string, opts LoadOptions, ctx *bundleExecCtx) {
	bundlePath := filepath.Join(bundleDir, bundleFilename)
	lockPath := filepath.Join(bundleDir, lockFilename)

	data, err := ReadBundleFile(bundlePath)
	if err != nil {
		ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Reason: err.Error(), Class: classifyBundleFileReadError(err)})
		return
	}
	lock, err := ReadLockFile(lockPath)
	if err != nil {
		ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Reason: fmt.Sprintf("reading lock file: %v", err), Class: BundleErrorClassIntegrity})
		return
	}

	trustEmbeddedKeys := !opts.SkipEmbeddedKeys
	policy := TrustPolicy{
		TrustedKeys:       opts.TrustedKeys,
		TrustEmbeddedKeys: trustEmbeddedKeys,
		AllowUnsigned:     opts.AllowUnsigned,
	}
	if err := VerifyIntegrityBytesWithPolicy(data, bundleDir, lock.Unsigned, lock.SignerFingerprint, lock.BundleSHA256, policy); err != nil {
		ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Reason: fmt.Sprintf("integrity check: %v", err), Class: BundleErrorClassIntegrity})
		return
	}

	bundle, err := ParseBundle(data)
	if err != nil {
		ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Reason: fmt.Sprintf("parse error: %v", err), Class: BundleErrorClassIntegrity})
		return
	}
	bundleWarnings := make([]string, 0, 1)

	if err := CheckMinWatchmanVerdict(bundle.MinWatchman, opts.WatchmanVersion); err != nil {
		if !errors.Is(err, ErrUnverifiableVersion) || !opts.AllowUnversionedLoad {
			ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Reason: err.Error(), Class: BundleErrorClassAvailability})
			return
		}
		bundleWarnings = append(bundleWarnings, fmt.Sprintf(
			"bundle %q loaded although min_watchman %q could not be verified: running version %q is not a released version",
			bundle.Name, bundle.MinWatchman, opts.WatchmanVersion))
	}
	if warning, err := TestedThroughWatchmanWarning(bundle.TestedThroughWatchman, opts.WatchmanVersion); err != nil {
		ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Reason: err.Error(), Class: BundleErrorClassIntegrity})
		return
	} else if warning != "" {
		bundleWarnings = append(bundleWarnings, fmt.Sprintf("bundle %q: %s", bundle.Name, warning))
	}

	official := !lock.Unsigned && strings.HasPrefix(bundle.Name, reservedBundlePrefix) && isOfficialFingerprint(lock.SignerFingerprint, trustEmbeddedKeys)
	if strings.HasPrefix(bundle.Name, reservedBundlePrefix) && !official {
		ctx.Result.Errors = append(ctx.Result.Errors, BundleError{
			Name:   dirName,
			Reason: fmt.Sprintf("bundle name %q uses reserved prefix %q but signer is not official", bundle.Name, reservedBundlePrefix),
			Class:  BundleErrorClassIntegrity,
		})
		return
	}

	if fr := CheckFormatFloor(bundle, ctx.FreshnessState); !fr.OK {
		ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Official: official, Reason: fr.Message, Class: BundleErrorClassIntegrity})
		return
	}

	expired := false
	if bundle.FormatVersion >= 2 {
		if lock.Unsigned {
			ctx.Result.Errors = append(ctx.Result.Errors, BundleError{
				Name:     dirName,
				Official: official,
				Class:    BundleErrorClassIntegrity,
				Reason:   "format_version 2 bundles must be signed (unsigned v2 bundles are rejected)",
			})
			return
		}
		if err := CheckTierKeyBinding(bundle, lock.SignerFingerprint, opts.TierKeyMapping); err != nil {
			ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Official: official, Reason: err.Error(), Class: BundleErrorClassIntegrity})
			return
		}
		if err := CheckRequiredFeatures(bundle.RequiredFeatures); err != nil {
			ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Official: official, Reason: err.Error(), Class: BundleErrorClassAvailability})
			return
		}
		fr := CheckFreshness(bundle, ctx.FreshnessState, ctx.Now, opts.AllowStale)
		if !fr.OK {
			class := BundleErrorClassAvailability
			if fr.Rollback || fr.Expired {
				class = BundleErrorClassIntegrity
			}
			ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Official: official, Reason: fr.Message, Class: class})
			return
		}
		if fr.Expired {
			expired = true
			bundleWarnings = append(bundleWarnings, fr.Message)
		}
	}

	stagedCtx := &bundleExecCtx{
		MinRank:        ctx.MinRank,
		Result:         &LoadResult{Warnings: bundleWarnings},
		FreshnessState: cloneFreshnessState(ctx.FreshnessState),
		Now:            ctx.Now,
		Definitions:    ctx.Definitions,
	}
	if bundle.FormatVersion >= 2 {
		RecordVersion(stagedCtx.FreshnessState, bundle.Tier, bundle.Name, bundle.MonotonicVersion)
	}
	RecordFormat(stagedCtx.FreshnessState, bundle.Name, bundle.FormatVersion)

	loaded := LoadedBundle{
		Name:                  bundle.Name,
		Version:               bundle.Version,
		TestedThroughWatchman: bundle.TestedThroughWatchman,
		Tier:                  bundle.Tier,
		MonotonicVersion:      bundle.MonotonicVersion,
		Source:                lock.Source,
		Unsigned:              lock.Unsigned,
		Expired:               expired,
	}

	for i := range bundle.Rules {
		r := &bundle.Rules[i]
		if r.Status == StatusDeprecated {
			continue
		}
		if r.Status == StatusExperimental && !opts.IncludeExperimental {
			continue
		}
		if confidenceRank[r.Confidence] < ctx.MinRank {
			continue
		}
		nsID := NamespacedID(bundle.Name, r.ID)
		if isDisabled(nsID, opts.Disabled) {
			continue
		}
		patternName := nsID
		if bundle.Name == StandardBundleName {
			patternName = r.Name
		}
		definition, ok := stagedCtx.ruleTypeDefinitionFor(r.Type)
		if !ok || definition.Load == nil {
			ctx.Result.Errors = append(ctx.Result.Errors, BundleError{
				Name:   dirName,
				Reason: fmt.Sprintf("rule type %q has no runtime loader", r.Type),
				Class:  BundleErrorClassIntegrity,
			})
			return
		}
		if err := definition.Load(stagedCtx, bundle, r, patternName, nsID, &loaded); err != nil {
			ctx.Result.Errors = append(ctx.Result.Errors, BundleError{Name: dirName, Official: official, Reason: err.Error(), Class: BundleErrorClassIntegrity})
			return
		}
	}

	loaded.Rules = loaded.DLP + loaded.Injection + loaded.ToolPoison
	ctx.Result.DLP = append(ctx.Result.DLP, stagedCtx.Result.DLP...)
	ctx.Result.Injection = append(ctx.Result.Injection, stagedCtx.Result.Injection...)
	ctx.Result.ToolPoison = append(ctx.Result.ToolPoison, stagedCtx.Result.ToolPoison...)
	ctx.Result.Warnings = append(ctx.Result.Warnings, stagedCtx.Result.Warnings...)
	*ctx.FreshnessState = *stagedCtx.FreshnessState
	ctx.Result.Loaded = append(ctx.Result.Loaded, loaded)
}

func loadDLPRule(ctx *bundleExecCtx, bundle *Bundle, rule *Rule, patternName, _ string, loaded *LoadedBundle) error {
	ctx.Result.DLP = append(ctx.Result.DLP, config.DLPPattern{
		Name:          patternName,
		Regex:         rule.Pattern.Regex,
		Severity:      rule.Severity,
		Validator:     rule.Pattern.Validator,
		Bundle:        bundle.Name,
		BundleVersion: bundle.Version,
	})
	loaded.DLP++
	return nil
}

func caseInsensitiveRuleRegex(regex string) string {
	flags, ok := leadingRegexFlags(regex)
	if !ok {
		return "(?i)" + regex
	}
	if strings.ContainsRune(flags, 'i') {
		return regex
	}
	return "(?i" + regex[len("(?"):]
}

func leadingRegexFlags(regex string) (string, bool) {
	if !strings.HasPrefix(regex, "(?") {
		return "", false
	}
	end := strings.IndexByte(regex, ')')
	if end <= len("(?") {
		return "", false
	}
	flags := regex[len("(?"):end]
	if strings.Count(flags, "-") > 1 || strings.Trim(flags, "imsU-") != "" {
		return "", false
	}
	return flags, true
}

func loadInjectionRule(ctx *bundleExecCtx, bundle *Bundle, rule *Rule, patternName, _ string, loaded *LoadedBundle) error {
	ctx.Result.Injection = append(ctx.Result.Injection, config.ResponseScanPattern{
		Name:          patternName,
		Regex:         caseInsensitiveRuleRegex(rule.Pattern.Regex),
		Bundle:        bundle.Name,
		BundleVersion: bundle.Version,
	})
	loaded.Injection++
	return nil
}

func loadToolPoisonRule(ctx *bundleExecCtx, bundle *Bundle, rule *Rule, _, namespacedID string, loaded *LoadedBundle) error {
	compiled, err := regexp.Compile(caseInsensitiveRuleRegex(rule.Pattern.Regex))
	if err != nil {
		return fmt.Errorf("compile tool-poison rule %q after validation: %w", rule.ID, err)
	}
	ctx.Result.ToolPoison = append(ctx.Result.ToolPoison, CompiledToolPoisonRule{
		Name:          namespacedID,
		RuleID:        namespacedID,
		Re:            compiled,
		ScanField:     rule.Pattern.ScanField,
		Bundle:        bundle.Name,
		BundleVersion: bundle.Version,
	})
	loaded.ToolPoison++
	return nil
}

// ReadBundleFile safely reads a non-symlink regular bundle file up to MaxBundleFileSize.
func ReadBundleFile(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, fmt.Errorf("stat bundle file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("bundle file %q is not a regular non-symlink file", clean)
	}
	if info.Size() > MaxBundleFileSize {
		return nil, fmt.Errorf("size %d exceeds maximum %d bytes: %w", info.Size(), MaxBundleFileSize, errBundleFileTooLarge)
	}
	f, err := securefile.OpenRegularNonblocking(clean)
	if err != nil {
		return nil, fmt.Errorf("opening bundle file: %w", err)
	}
	defer func() { _ = f.Close() }()
	got, statErr := f.Stat()
	if statErr != nil {
		return nil, fmt.Errorf("stat opened bundle file: %w", statErr)
	}
	if !got.Mode().IsRegular() || !os.SameFile(info, got) {
		return nil, fmt.Errorf("bundle file changed identity during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxBundleFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading bundle file: %w", err)
	}
	if len(data) > MaxBundleFileSize {
		return nil, fmt.Errorf("size exceeds maximum %d bytes: %w", MaxBundleFileSize, errBundleFileTooLarge)
	}
	return data, nil
}

func classifyBundleFileReadError(err error) BundleErrorClass {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, errBundleFileTooLarge) {
		return BundleErrorClassIntegrity
	}
	return BundleErrorClassAvailability
}

func isDisabled(nsID string, disabled []string) bool {
	for _, pattern := range disabled {
		if nsID == pattern {
			return true
		}
		if matched, err := path.Match(pattern, nsID); err == nil && matched {
			return true
		}
	}
	return false
}

func isOfficialFingerprint(fp string, trustEmbeddedKeys bool) bool {
	if !trustEmbeddedKeys {
		return false
	}
	for _, key := range EmbeddedKeyring() {
		if KeyFingerprint(key) == fp {
			return true
		}
	}
	return false
}
