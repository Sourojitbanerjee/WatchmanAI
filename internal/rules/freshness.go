// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// FreshnessState records monotonic version high-water marks and format floors
// per installed bundle identity for rollback prevention.
type FreshnessState struct {
	HighestSeen map[string]uint64 `json:"highest_seen"`
	FormatFloor map[string]int    `json:"format_floor,omitempty"`
	Context     string            `json:"context,omitempty"`
	Digest      string            `json:"digest,omitempty"`
}

const (
	freshnessFilename      = ".freshness.json"
	freshnessContextFile   = "context.json"
	maxFreshnessStateBytes = 1 << 20
	watchmanStateDir       = ".watchman-state"
)

type freshnessContext struct {
	Context string `json:"context"`
}

// FreshnessResult reports monotonic rollback and expiration checks for a v2+ bundle.
type FreshnessResult struct {
	OK       bool
	Expired  bool
	Rollback bool
	Message  string
}

func freshnessKey(tier, name string) string {
	return tier + ":" + name
}

// CheckFreshness validates a v2+ bundle's monotonic_version and expires_at timestamp.
func CheckFreshness(b *Bundle, state *FreshnessState, now time.Time, allowStale bool) FreshnessResult {
	if b.FormatVersion < 2 {
		return FreshnessResult{OK: true}
	}
	key := freshnessKey(b.Tier, b.Name)
	if highest, ok := state.HighestSeen[key]; ok {
		if b.MonotonicVersion < highest {
			return FreshnessResult{
				Rollback: true,
				Message: fmt.Sprintf("version rollback: bundle %q v%d is below highest seen v%d for tier %q",
					b.Name, b.MonotonicVersion, highest, b.Tier),
			}
		}
	}
	if b.ExpiresAt != "" {
		expiresAt, err := parseRFC3339(b.ExpiresAt)
		if err == nil && now.After(expiresAt) {
			if !allowStale {
				return FreshnessResult{
					Expired: true,
					Message: fmt.Sprintf("bundle %q expired at %s (use --allow-stale to override)",
						b.Name, b.ExpiresAt),
				}
			}
			return FreshnessResult{
				OK:      true,
				Expired: true,
				Message: fmt.Sprintf("WARNING: bundle %q expired at %s (running in stale mode)", b.Name, b.ExpiresAt),
			}
		}
	}
	return FreshnessResult{OK: true}
}

// CheckFormatFloor rejects downgrading an identity from v2 back to v1.
func CheckFormatFloor(b *Bundle, state *FreshnessState) FreshnessResult {
	if floor := state.FormatFloor[b.Name]; floor > b.FormatVersion {
		return FreshnessResult{
			Rollback: true,
			Message: fmt.Sprintf("format rollback: bundle %q format_version %d is below highest accepted format %d",
				b.Name, b.FormatVersion, floor),
		}
	}
	return FreshnessResult{OK: true}
}

// RecordVersion advances the high-water mark for tier:name if version is higher.
func RecordVersion(state *FreshnessState, tier, name string, version uint64) {
	if state.HighestSeen == nil {
		state.HighestSeen = make(map[string]uint64)
	}
	key := freshnessKey(tier, name)
	if version > state.HighestSeen[key] {
		state.HighestSeen[key] = version
	}
}

// RecordFormat advances the format floor for bundle name if format is higher.
func RecordFormat(state *FreshnessState, name string, format int) {
	if state.FormatFloor == nil {
		state.FormatFloor = make(map[string]int)
	}
	if format > state.FormatFloor[name] {
		state.FormatFloor[name] = format
	}
}

// LoadFreshnessState recovers any interrupted transactions and loads freshness state.
func LoadFreshnessState(rulesDir string) (*FreshnessState, error) {
	var state *FreshnessState
	err := WithFreshnessLock(rulesDir, func() error {
		if err := RecoverBundleTransactionsLocked(rulesDir); err != nil {
			return fmt.Errorf("recover bundle transactions: %w", err)
		}
		var loadErr error
		state, loadErr = LoadFreshnessStateLocked(rulesDir)
		return loadErr
	})
	if err != nil {
		return nil, err
	}
	return state, nil
}

// LoadFreshnessStateLocked loads primary/secondary freshness state while holding the lock.
func LoadFreshnessStateLocked(rulesDir string) (*FreshnessState, error) {
	state, found, err := readFreshnessStatePair(rulesDir)
	if err != nil {
		return nil, err
	}
	if found {
		return state, nil
	}
	return &FreshnessState{HighestSeen: make(map[string]uint64), FormatFloor: make(map[string]int)}, nil
}

func readFreshnessStatePair(rulesDir string) (*FreshnessState, bool, error) {
	primary, primaryFound, err := readFreshnessStateFile(filepath.Join(rulesDir, freshnessFilename), rulesDir, "freshness state")
	if err != nil {
		return nil, false, err
	}
	secondary, secondaryFound, err := readFreshnessStateFile(freshnessSecondaryPath(rulesDir), rulesDir, "freshness secondary state")
	if err != nil {
		return nil, false, err
	}
	switch {
	case primaryFound && secondaryFound:
		if !freshnessStatesEqual(primary, secondary) {
			return nil, false, fmt.Errorf("freshness state mismatch between primary and secondary copy")
		}
		return primary, true, nil
	case primaryFound:
		if err := writeFreshnessStateFile(freshnessSecondaryPath(rulesDir), rulesDir, primary); err != nil {
			return nil, false, fmt.Errorf("backfill freshness secondary state: %w", err)
		}
		if err := writeFreshnessContext(rulesDir); err != nil {
			return nil, false, fmt.Errorf("backfill freshness context: %w", err)
		}
		return primary, true, nil
	case secondaryFound:
		if err := writeFreshnessStateFile(filepath.Join(rulesDir, freshnessFilename), rulesDir, secondary); err != nil {
			return nil, false, fmt.Errorf("restore freshness primary state: %w", err)
		}
		if err := writeFreshnessContext(rulesDir); err != nil {
			return nil, false, fmt.Errorf("backfill freshness context: %w", err)
		}
		return secondary, true, nil
	default:
		contextFound, contextErr := readFreshnessContext(rulesDir)
		if contextErr != nil {
			return nil, false, contextErr
		}
		if contextFound {
			return nil, false, fmt.Errorf("freshness state missing while freshness context is present (fail-closed: run `watchman rules reset-freshness --rules-dir %s` after verifying installed bundles)", rulesDir)
		}
		return nil, false, nil
	}
}

func readFreshnessStateFile(path, rulesDir, label string) (*FreshnessState, bool, error) {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: maxFreshnessStateBytes, OwnedState: true})
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("load %s: %w (fail-closed: run explicit reset)", label, err)
	}
	var state FreshnessState
	if err := jsonscan.RejectNonCanonicalFields(data, &state); err != nil {
		return nil, false, fmt.Errorf("parse %s: %w (fail-closed: run explicit reset)", label, err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, false, fmt.Errorf("parse %s: %w (fail-closed: run explicit reset)", label, err)
	}
	if state.HighestSeen == nil {
		state.HighestSeen = make(map[string]uint64)
	}
	if state.FormatFloor == nil {
		state.FormatFloor = make(map[string]int)
	}
	if state.Context != "" && state.Context != freshnessContextID(rulesDir) {
		return nil, false, fmt.Errorf("%s context mismatch", label)
	}
	if state.Digest != "" && state.Digest != freshnessDigest(rulesDir, state.HighestSeen, state.FormatFloor) {
		return nil, false, fmt.Errorf("%s digest mismatch", label)
	}
	return &state, true, nil
}

// SaveFreshnessState persists primary, secondary, and context guard files atomically.
func SaveFreshnessState(rulesDir string, state *FreshnessState) error {
	path := filepath.Join(rulesDir, freshnessFilename)
	if err := writeFreshnessStateFile(path, rulesDir, state); err != nil {
		return err
	}
	if err := writeFreshnessStateFile(freshnessSecondaryPath(rulesDir), rulesDir, state); err != nil {
		return err
	}
	return writeFreshnessContext(rulesDir)
}

func writeFreshnessStateFile(path, rulesDir string, state *FreshnessState) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(path)), 0o750); err != nil {
		return fmt.Errorf("create freshness state dir: %w", err)
	}
	copyState := &FreshnessState{
		HighestSeen: make(map[string]uint64, len(state.HighestSeen)),
		FormatFloor: make(map[string]int, len(state.FormatFloor)),
	}
	for k, v := range state.HighestSeen {
		copyState.HighestSeen[k] = v
	}
	for k, v := range state.FormatFloor {
		copyState.FormatFloor[k] = v
	}
	copyState.Context = freshnessContextID(rulesDir)
	copyState.Digest = freshnessDigest(rulesDir, copyState.HighestSeen, copyState.FormatFloor)
	data, err := json.MarshalIndent(copyState, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal freshness state: %w", err)
	}
	if len(data) > maxFreshnessStateBytes {
		return fmt.Errorf("freshness state exceeds %d bytes", maxFreshnessStateBytes)
	}
	return atomicfile.Write(filepath.Clean(path), data, 0o600)
}

func freshnessSecondaryPath(rulesDir string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(rulesDir)))
	return filepath.Join(rulesDir, watchmanStateDir, "rules-freshness", hex.EncodeToString(sum[:16])+".json")
}

func freshnessContextPath(rulesDir string) string {
	return filepath.Join(rulesDir, watchmanStateDir, "rules-freshness", freshnessContextFile)
}

func freshnessContextID(rulesDir string) string {
	sum := sha256.Sum256([]byte("rules-freshness-v1\n" + filepath.Clean(rulesDir)))
	return hex.EncodeToString(sum[:])
}

func freshnessDigest(rulesDir string, highest map[string]uint64, formats map[string]int) string {
	keys := make([]string, 0, len(highest))
	for k := range highest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("rules-freshness-v1\n")
	b.WriteString(freshnessContextID(rulesDir))
	for _, k := range keys {
		_, _ = fmt.Fprintf(&b, "\n%s=%d", k, highest[k])
	}
	formatKeys := make([]string, 0, len(formats))
	for k := range formats {
		formatKeys = append(formatKeys, k)
	}
	sort.Strings(formatKeys)
	for _, k := range formatKeys {
		_, _ = fmt.Fprintf(&b, "\nformat:%s=%d", k, formats[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func readFreshnessContext(rulesDir string) (bool, error) {
	data, err := securefile.Read(freshnessContextPath(rulesDir), securefile.Options{MaxBytes: maxFreshnessStateBytes, OwnedState: true})
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("read freshness context: %w", err)
	}
	var ctx freshnessContext
	if err := jsonscan.RejectNonCanonicalFields(data, &ctx); err != nil {
		return false, fmt.Errorf("parse freshness context: %w", err)
	}
	if err := json.Unmarshal(data, &ctx); err != nil {
		return false, fmt.Errorf("parse freshness context: %w", err)
	}
	if ctx.Context != freshnessContextID(rulesDir) {
		return false, fmt.Errorf("freshness context mismatch")
	}
	return true, nil
}

func writeFreshnessContext(rulesDir string) error {
	path := freshnessContextPath(rulesDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create freshness context dir: %w", err)
	}
	data, err := json.Marshal(freshnessContext{Context: freshnessContextID(rulesDir)})
	if err != nil {
		return fmt.Errorf("marshal freshness context: %w", err)
	}
	return atomicfile.Write(filepath.Clean(path), append(data, '\n'), 0o600)
}

func freshnessStatesEqual(a, b *FreshnessState) bool {
	if len(a.HighestSeen) != len(b.HighestSeen) || len(a.FormatFloor) != len(b.FormatFloor) {
		return false
	}
	for k, v := range a.HighestSeen {
		if b.HighestSeen[k] != v {
			return false
		}
	}
	for k, v := range a.FormatFloor {
		if b.FormatFloor[k] != v {
			return false
		}
	}
	return true
}

// ResetFreshnessStateFromInstalledBundles reseeds rollback floors from currently installed v2+ bundles.
func ResetFreshnessStateFromInstalledBundles(rulesDir string) error {
	state := &FreshnessState{HighestSeen: make(map[string]uint64), FormatFloor: make(map[string]int)}
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return SaveFreshnessState(rulesDir, state)
		}
		return fmt.Errorf("read rules directory for freshness reset: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), ".bak") {
			continue
		}
		bundleDir := filepath.Join(rulesDir, entry.Name())
		if _, err := os.Stat(filepath.Join(bundleDir, lockFilename)); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("stat bundle lock for freshness reset: %w", err)
		}
		data, err := ReadBundleFile(filepath.Join(bundleDir, bundleFilename))
		if err != nil {
			return fmt.Errorf("read bundle for freshness reset: %w", err)
		}
		bundle, err := ParseBundle(data)
		if err != nil {
			return fmt.Errorf("parse bundle for freshness reset: %w", err)
		}
		RecordFormat(state, bundle.Name, bundle.FormatVersion)
		if bundle.FormatVersion >= 2 {
			RecordVersion(state, bundle.Tier, bundle.Name, bundle.MonotonicVersion)
		}
	}
	return SaveFreshnessState(rulesDir, state)
}

// CheckTierKeyBinding binds a bundle's declared key_id and tier to the actual signer fingerprint.
func CheckTierKeyBinding(b *Bundle, signerFingerprint string, keyMapping map[string]string) error {
	if b.FormatVersion < 2 || b.KeyID == "" {
		return nil
	}
	if b.KeyID != signerFingerprint {
		return fmt.Errorf("key_id mismatch: bundle declares %q but signed by %q", b.KeyID, signerFingerprint)
	}
	if expectedKey, ok := keyMapping[b.Tier]; ok {
		if signerFingerprint != expectedKey {
			return fmt.Errorf("tier-key binding: tier %q requires key %q but signed by %q",
				b.Tier, expectedKey, signerFingerprint)
		}
	}
	return nil
}
