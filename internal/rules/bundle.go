// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Bundle represents a parsed and validated external detection rule bundle.
type Bundle struct {
	FormatVersion         int      `yaml:"format_version"`
	Name                  string   `yaml:"name"`
	Version               string   `yaml:"version"`
	Author                string   `yaml:"author"`
	Description           string   `yaml:"description"`
	Homepage              string   `yaml:"homepage"`
	MinWatchman           string   `yaml:"min_watchman"`
	TestedThroughWatchman string   `yaml:"tested_through_watchman"`
	License               string   `yaml:"license"`
	Tier                  string   `yaml:"tier"`
	MonotonicVersion      uint64   `yaml:"monotonic_version"`
	PublishedAt           string   `yaml:"published_at"`
	ExpiresAt             string   `yaml:"expires_at"`
	RequiredFeatures      []string `yaml:"required_features"`
	KeyID                 string   `yaml:"key_id"`
	Rules                 []Rule   `yaml:"rules"`
}

// Rule represents one detection rule inside a Bundle.
type Rule struct {
	ID          string      `yaml:"id"`
	Type        string      `yaml:"type"`
	Status      string      `yaml:"status"`
	Name        string      `yaml:"name"`
	Description string      `yaml:"description"`
	Severity    string      `yaml:"severity"`
	Confidence  string      `yaml:"confidence"`
	References  []string    `yaml:"references"`
	Tags        []string    `yaml:"tags"`
	Pattern     RulePattern `yaml:"pattern"`
}

// RulePattern specifies the regex matcher and validator/scope parameters for a Rule.
// External bundles are strictly deny-only: exempt_domains is refused.
type RulePattern struct {
	Regex         string   `yaml:"regex"`
	ScanField     string   `yaml:"scan_field"`
	Validator     string   `yaml:"validator,omitempty"`
	ExemptDomains []string `yaml:"exempt_domains"`
}

const (
	RuleTypeDLP        = "dlp"
	RuleTypeInjection  = "injection"
	RuleTypeToolPoison = "tool-poison"

	StatusExperimental = "experimental"
	StatusStable       = "stable"
	StatusDeprecated   = "deprecated"

	severityCritical = "critical"
	severityHigh     = "high"
	severityMedium   = "medium"
	severityLow      = "low"

	confidenceHigh   = "high"
	confidenceMedium = "medium"
	confidenceLow    = "low"

	TierStandard  = "standard"
	TierCommunity = "community"
	TierPro       = "pro"
)

var validTiers = map[string]bool{
	TierStandard:  true,
	TierCommunity: true,
	TierPro:       true,
}

// KnownFeatures lists engine capabilities that external rule bundles may require.
var KnownFeatures = map[string]bool{
	"dlp":            true,
	"injection":      true,
	"tool_poison":    true,
	"chain":          true,
	"ssrf":           true,
	"response":       true,
	"encoding_aware": true,
	"checksum":       true,
}

var (
	featureNameRegex  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	strictSemverRegex = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
)

// CheckRequiredFeatures verifies that every declared required feature is known to this binary.
func CheckRequiredFeatures(required []string) error {
	for _, f := range required {
		if !featureNameRegex.MatchString(f) {
			return fmt.Errorf("invalid feature name %q (must be 1-64 lowercase alphanumeric chars with underscores)", f)
		}
		if !KnownFeatures[f] {
			return fmt.Errorf("bundle requires unknown feature %q (upgrade watchman to use this bundle)", f)
		}
	}
	return nil
}

const (
	MaxBundleFileSize = 1 << 20 // 1 MiB
	MaxRuleCount      = 1000
	MaxRegexLength    = 4096
	MaxBundleNameLen  = 64
	MaxRuleIDLen      = 96
	MinNameLen        = 3
	MinRuleIDLen      = 3
	MaxFormatVersion  = 2

	scanFieldDescription = "description"
	scanFieldName        = "name"
)

var (
	bundleNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)
	ruleIDRegex     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,94}[a-z0-9]$`)
)

var validStatuses = map[string]bool{
	StatusExperimental: true,
	StatusStable:       true,
	StatusDeprecated:   true,
}

var validSeverities = map[string]bool{
	severityCritical: true,
	severityHigh:     true,
	severityMedium:   true,
	severityLow:      true,
}

var validConfidences = map[string]bool{
	confidenceHigh:   true,
	confidenceMedium: true,
	confidenceLow:    true,
}

// ParseBundle strictly decodes YAML into a Bundle (rejecting unknown fields) and validates it.
func ParseBundle(data []byte) (*Bundle, error) {
	if len(data) > MaxBundleFileSize {
		return nil, fmt.Errorf("parse bundle: size %d exceeds maximum of %d bytes", len(data), MaxBundleFileSize)
	}
	var b Bundle
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&b); err != nil {
		return nil, fmt.Errorf("parse bundle: %w", err)
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return &b, nil
}

// Validate validates bundle headers, v2 freshness metadata, and every rule.
func (b *Bundle) Validate() error {
	if b.FormatVersion < 1 || b.FormatVersion > MaxFormatVersion {
		return fmt.Errorf("validate bundle: format_version must be 1-%d, got %d", MaxFormatVersion, b.FormatVersion)
	}
	if err := ValidateBundleName(b.Name); err != nil {
		return fmt.Errorf("validate bundle: name: %w", err)
	}
	if _, err := ParseCalVer(b.Version); err != nil {
		return fmt.Errorf("validate bundle: version: %w", err)
	}
	if b.Author == "" {
		return fmt.Errorf("validate bundle: author must not be empty")
	}
	if b.Description == "" {
		return fmt.Errorf("validate bundle: description must not be empty")
	}
	if b.TestedThroughWatchman != "" {
		if _, err := parseStrictSemverVersion(b.TestedThroughWatchman); err != nil {
			return fmt.Errorf("validate bundle: invalid tested_through_watchman %q: %w", b.TestedThroughWatchman, err)
		}
	}
	if b.FormatVersion >= 2 {
		if err := b.validateV2Fields(); err != nil {
			return err
		}
	}
	if len(b.Rules) > MaxRuleCount {
		return fmt.Errorf("validate bundle: %d rules exceeds maximum of %d", len(b.Rules), MaxRuleCount)
	}
	seen := make(map[string]bool, len(b.Rules))
	for i := range b.Rules {
		if err := validateRule(&b.Rules[i], seen); err != nil {
			return fmt.Errorf("validate bundle: rule[%d]: %w", i, err)
		}
	}
	return nil
}

func (b *Bundle) validateV2Fields() error {
	if !validTiers[b.Tier] {
		return fmt.Errorf("validate bundle: invalid tier %q (must be standard, community, or pro)", b.Tier)
	}
	if b.MonotonicVersion == 0 {
		return fmt.Errorf("validate bundle: monotonic_version must be > 0")
	}
	if b.PublishedAt == "" {
		return fmt.Errorf("validate bundle: published_at must not be empty")
	}
	if _, err := parseRFC3339(b.PublishedAt); err != nil {
		return fmt.Errorf("validate bundle: published_at: %w", err)
	}
	if b.ExpiresAt == "" {
		return fmt.Errorf("validate bundle: expires_at must not be empty")
	}
	if _, err := parseRFC3339(b.ExpiresAt); err != nil {
		return fmt.Errorf("validate bundle: expires_at: %w", err)
	}
	if b.KeyID == "" {
		return fmt.Errorf("validate bundle: key_id must not be empty for v2+ bundles")
	}
	for _, f := range b.RequiredFeatures {
		if !featureNameRegex.MatchString(f) {
			return fmt.Errorf("validate bundle: required_features entry %q must be 1-64 lowercase alphanumeric chars with underscores", f)
		}
	}
	return nil
}

func validateRule(r *Rule, seen map[string]bool) error {
	if err := ValidateRuleID(r.ID); err != nil {
		return fmt.Errorf("id: %w", err)
	}
	if seen[r.ID] {
		return fmt.Errorf("duplicate rule id %q", r.ID)
	}
	seen[r.ID] = true

	definition, ok := ruleTypeDefinitionFor(r.Type)
	if !ok {
		return fmt.Errorf("invalid type %q for rule %q", r.Type, r.ID)
	}
	if !validStatuses[r.Status] {
		return fmt.Errorf("invalid status %q for rule %q", r.Status, r.ID)
	}
	if r.Name == "" {
		return fmt.Errorf("name must not be empty for rule %q", r.ID)
	}
	if r.Description == "" {
		return fmt.Errorf("description must not be empty for rule %q", r.ID)
	}
	if !validSeverities[r.Severity] {
		return fmt.Errorf("invalid severity %q for rule %q", r.Severity, r.ID)
	}
	if !validConfidences[r.Confidence] {
		return fmt.Errorf("invalid confidence %q for rule %q", r.Confidence, r.ID)
	}
	return validatePattern(&r.Pattern, definition, r.ID)
}

func validatePattern(p *RulePattern, definition ruleTypeDefinition, ruleID string) error {
	// Fail closed on any exempt_domains entry in external bundles: bundles are strictly deny-only.
	if len(p.ExemptDomains) > 0 {
		return fmt.Errorf("exempt_domains is forbidden in rule bundle rule %q (external bundles are deny-only; configure exemptions locally)", ruleID)
	}
	if p.Regex == "" {
		return fmt.Errorf("regex must not be empty for rule %q", ruleID)
	}
	if len(p.Regex) > MaxRegexLength {
		return fmt.Errorf("regex length %d exceeds maximum of %d for rule %q", len(p.Regex), MaxRegexLength, ruleID)
	}
	if _, err := regexp.Compile(p.Regex); err != nil {
		return fmt.Errorf("invalid regex for rule %q: %w", ruleID, err)
	}
	if p.Validator != "" {
		if len(definition.ValidatorValues) == 0 {
			return fmt.Errorf("validator is only valid for %s rules (rule %q)", RuleTypeDLP, ruleID)
		}
		if !slices.Contains(definition.ValidatorValues, p.Validator) {
			return fmt.Errorf("invalid validator %q for rule %q", p.Validator, ruleID)
		}
	}
	if len(definition.ScanFieldValues) > 0 {
		if p.ScanField == "" {
			p.ScanField = definition.DefaultScanField
		} else if !slices.Contains(definition.ScanFieldValues, p.ScanField) {
			return fmt.Errorf("invalid scan_field %q for rule %q (must be %q or %q)", p.ScanField, ruleID, scanFieldDescription, scanFieldName)
		}
	} else if p.ScanField != "" {
		return fmt.Errorf("scan_field is only valid for %s rules (rule %q)", RuleTypeToolPoison, ruleID)
	}
	return nil
}

// ValidateBundleName validates a bundle identifier (3-64 lowercase alphanumeric/hyphen).
func ValidateBundleName(name string) error {
	if !bundleNameRegex.MatchString(name) {
		return fmt.Errorf("bundle name %q must match %s (3-%d lowercase alphanumeric chars and hyphens, no leading/trailing hyphen)",
			name, bundleNameRegex.String(), MaxBundleNameLen)
	}
	return nil
}

// ValidateRuleID validates a rule identifier (3-96 lowercase alphanumeric/hyphen).
func ValidateRuleID(id string) error {
	if !ruleIDRegex.MatchString(id) {
		return fmt.Errorf("rule id %q must match %s (3-%d lowercase alphanumeric chars and hyphens, no leading/trailing hyphen)",
			id, ruleIDRegex.String(), MaxRuleIDLen)
	}
	return nil
}

// NamespacedID builds "bundleName:ruleID".
func NamespacedID(bundleName, ruleID string) string {
	return bundleName + ":" + ruleID
}

// ErrUnverifiableVersion indicates a source/dev build cannot prove min_watchman.
var ErrUnverifiableVersion = errors.New("check min watchman")

// CheckMinWatchman enforces minVersion against currentVersion, optionally permitting
// unverifiable development versions when allowUnversioned is true.
func CheckMinWatchman(minVersion, currentVersion string, allowUnversioned bool) error {
	err := CheckMinWatchmanVerdict(minVersion, currentVersion)
	if err != nil && allowUnversioned && errors.Is(err, ErrUnverifiableVersion) {
		return nil
	}
	return err
}

// CheckMinWatchmanVerdict returns the strict compatibility verdict for min_watchman.
func CheckMinWatchmanVerdict(minVersion, currentVersion string) error {
	if minVersion == "" {
		return nil
	}
	minSemver, err := parseSemverVersion(minVersion)
	if err != nil {
		return fmt.Errorf("check min watchman: invalid min_watchman %q: %w", minVersion, err)
	}
	effectiveVersion := stripDirtyMarker(currentVersion)
	if isDevelopmentCurrentVersion(effectiveVersion) {
		return fmt.Errorf(
			"%w: this build does not report a released version (%q), so the bundle requirement min_watchman %q cannot be verified; install a released binary, or set rules.allow_unversioned_bundle_load: true to load it unverified",
			ErrUnverifiableVersion, currentVersion, minVersion)
	}
	curSemver, err := parseSemverVersion(effectiveVersion)
	if err != nil {
		return fmt.Errorf("check min watchman: unrecognized current version %q (not a release or known development build)", currentVersion)
	}
	if compareSemverVersion(curSemver, minSemver) < 0 {
		return fmt.Errorf("check min watchman: current version %q is below minimum %q", currentVersion, minVersion)
	}
	return nil
}

// TestedThroughWatchmanWarning returns an advisory message when a bundle's
// tested_through_watchman ceiling is older than the running release version.
func TestedThroughWatchmanWarning(testedThrough, currentVersion string) (string, error) {
	if testedThrough == "" {
		return "", nil
	}
	ceiling, err := parseStrictSemverVersion(testedThrough)
	if err != nil {
		return "", fmt.Errorf("check tested through watchman: invalid tested_through_watchman %q: %w", testedThrough, err)
	}
	effectiveVersion := stripDirtyMarker(currentVersion)
	if isDevelopmentCurrentVersion(effectiveVersion) {
		return "", nil
	}
	current, err := parseTestedThroughCurrentVersion(effectiveVersion)
	if err != nil {
		return "", nil
	}
	if compareStrictSemverVersion(current, ceiling) <= 0 {
		return "", nil
	}
	return fmt.Sprintf("bundle tested through Watchman %q, but running %q; tested_through_watchman is advisory", testedThrough, currentVersion), nil
}

type semverVersion struct {
	major      int
	minor      int
	patch      int
	prerelease string
}

func parseSemverVersion(s string) (semverVersion, error) {
	s = strings.TrimPrefix(s, "v")
	prerelease := ""
	if idx := strings.Index(s, "+"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.Index(s, "-"); idx >= 0 {
		prerelease = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semverVersion{}, fmt.Errorf("expected 3 segments, got %d in %q", len(parts), s)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return semverVersion{}, fmt.Errorf("invalid major %q: %w", parts[0], err)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return semverVersion{}, fmt.Errorf("invalid minor %q: %w", parts[1], err)
	}
	patch, err := strconv.Atoi(parts[2])
	if err != nil {
		return semverVersion{}, fmt.Errorf("invalid patch %q: %w", parts[2], err)
	}
	return semverVersion{major: major, minor: minor, patch: patch, prerelease: prerelease}, nil
}

type strictSemverVersion struct {
	major      string
	minor      string
	patch      string
	prerelease string
}

func parseStrictSemverVersion(s string) (strictSemverVersion, error) {
	return parseStrictSemverParts(s)
}

func parseTestedThroughCurrentVersion(s string) (strictSemverVersion, error) {
	return parseStrictSemverParts(strings.TrimPrefix(s, "v"))
}

func parseStrictSemverParts(s string) (strictSemverVersion, error) {
	if !strictSemverRegex.MatchString(s) {
		return strictSemverVersion{}, fmt.Errorf("must be SemVer 2.0.0")
	}
	releaseAndPrerelease := strings.SplitN(strings.SplitN(s, "+", 2)[0], "-", 2)
	if len(releaseAndPrerelease) == 2 {
		for _, identifier := range strings.Split(releaseAndPrerelease[1], ".") {
			if len(identifier) > 1 && identifier[0] == '0' && isDigits(identifier) {
				return strictSemverVersion{}, fmt.Errorf("numeric prerelease identifier %q must not contain leading zeroes", identifier)
			}
		}
	}
	release := strings.Split(releaseAndPrerelease[0], ".")
	prerelease := ""
	if len(releaseAndPrerelease) == 2 {
		prerelease = releaseAndPrerelease[1]
	}
	return strictSemverVersion{major: release[0], minor: release[1], patch: release[2], prerelease: prerelease}, nil
}

func stripDirtyMarker(s string) string {
	trimmed := strings.TrimSpace(s)
	if strings.HasSuffix(trimmed, "-dirty") {
		return strings.TrimSuffix(trimmed, "-dirty")
	}
	if strings.HasSuffix(trimmed, ".dirty") {
		candidate := strings.TrimSuffix(trimmed, ".dirty")
		if isDevelopmentCurrentVersion(candidate) {
			return candidate
		}
		return trimmed
	}
	if strings.HasSuffix(trimmed, "+dirty") {
		return strings.TrimSuffix(trimmed, "+dirty")
	}
	return trimmed
}

func isDevelopmentCurrentVersion(s string) bool {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if s == "" || s == "dev" || s == "devel" || s == "(devel)" {
		return true
	}
	v, err := parseSemverVersion(s)
	if err == nil && prereleaseHasIdentifier(v.prerelease, "dev") {
		return true
	}
	return isGitDescribeVersion(s) || isBareGitCommitVersion(s)
}

func prereleaseHasIdentifier(prerelease, ident string) bool {
	for _, part := range strings.FieldsFunc(prerelease, func(r rune) bool { return r == '.' || r == '-' }) {
		if strings.EqualFold(part, ident) {
			return true
		}
	}
	return false
}

func isGitDescribeVersion(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) < 3 {
		return false
	}
	commits := parts[len(parts)-2]
	shorthash := parts[len(parts)-1]
	if _, err := strconv.ParseUint(commits, 10, 64); err != nil {
		return false
	}
	if !strings.HasPrefix(shorthash, "g") || len(shorthash) == 1 {
		return false
	}
	return isHexString(shorthash[1:])
}

func isBareGitCommitVersion(s string) bool {
	const minShortHashLen = 7
	return len(s) >= minShortHashLen && isHexString(s)
}

func isHexString(s string) bool {
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			continue
		}
		return false
	}
	return true
}

func compareSemverVersion(a, b semverVersion) int {
	if cmp := compareSemver(a.major, a.minor, a.patch, b.major, b.minor, b.patch); cmp != 0 {
		return cmp
	}
	if a.prerelease == b.prerelease {
		return 0
	}
	if a.prerelease == "" {
		return 1
	}
	if b.prerelease == "" {
		return -1
	}
	return comparePrerelease(a.prerelease, b.prerelease)
}

func comparePrerelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		aNum, aErr := strconv.ParseUint(aParts[i], 10, 64)
		bNum, bErr := strconv.ParseUint(bParts[i], 10, 64)
		switch {
		case aErr == nil && bErr == nil:
			if aNum < bNum {
				return -1
			}
			if aNum > bNum {
				return 1
			}
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			return strings.Compare(aParts[i], bParts[i])
		}
	}
	return cmpInt(len(aParts), len(bParts))
}

func compareStrictSemverVersion(a, b strictSemverVersion) int {
	for _, versions := range [][2]string{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if cmp := compareDecimalStrings(versions[0], versions[1]); cmp != 0 {
			return cmp
		}
	}
	if a.prerelease == b.prerelease {
		return 0
	}
	if a.prerelease == "" {
		return 1
	}
	if b.prerelease == "" {
		return -1
	}
	return compareStrictPrerelease(a.prerelease, b.prerelease)
}

func compareStrictPrerelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		aNumeric := isDigits(aParts[i])
		bNumeric := isDigits(bParts[i])
		switch {
		case aNumeric && bNumeric:
			return compareDecimalStrings(aParts[i], bParts[i])
		case aNumeric:
			return -1
		case bNumeric:
			return 1
		default:
			return strings.Compare(aParts[i], bParts[i])
		}
	}
	return cmpInt(len(aParts), len(bParts))
}

func compareDecimalStrings(a, b string) int {
	if len(a) != len(b) {
		return cmpInt(len(a), len(b))
	}
	return strings.Compare(a, b)
}

func compareSemver(aMajor, aMinor, aPatch, bMajor, bMinor, bPatch int) int {
	if aMajor != bMajor {
		return cmpInt(aMajor, bMajor)
	}
	if aMinor != bMinor {
		return cmpInt(aMinor, bMinor)
	}
	return cmpInt(aPatch, bPatch)
}

func parseRFC3339(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid RFC 3339 timestamp %q: %w", s, err)
	}
	return t, nil
}
