// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func installTestBundle(t *testing.T, rulesDir, dirName, yamlContent string, priv ed25519.PrivateKey, sign bool) {
	t.Helper()
	bdir := filepath.Join(rulesDir, dirName)
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(bdir, bundleFilename)
	if err := os.WriteFile(bundlePath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(yamlContent))
	lock := &LockFile{
		InstalledVersion: "2026.12.1",
		InstalledAt:      time.Now().UTC().Format(time.RFC3339),
		Source:           "test",
		BundleSHA256:     hex.EncodeToString(sum[:]),
		Unsigned:         !sign,
	}
	if sign {
		pub := priv.Public().(ed25519.PublicKey)
		lock.SignerFingerprint = KeyFingerprint(pub)
		sig, err := signing.SignBytes([]byte(yamlContent), priv)
		if err != nil {
			t.Fatal(err)
		}
		if err := signing.SaveSignature(sig, bundlePath+signing.SigExtension); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteLockFile(filepath.Join(bdir, lockFilename), lock); err != nil {
		t.Fatal(err)
	}
}

func sampleV2BundleYAML(name, tier, keyID string, mono uint64, minWatchman, expiresAt string) string {
	return `format_version: 2
name: ` + name + `
version: "2026.12.1"
author: "Watchman Security"
description: "Test detection bundle"
min_watchman: ` + minWatchman + `
tier: ` + tier + `
monotonic_version: ` + string(rune('0'+mono)) + `
published_at: "2026-12-01T00:00:00Z"
expires_at: "` + expiresAt + `"
required_features:
  - dlp
  - injection
key_id: "` + keyID + `"
rules:
  - id: custom-leak-001
    type: dlp
    status: stable
    name: Custom API Secret
    description: Detects synthetic WMKEY secrets
    severity: critical
    confidence: high
    pattern:
      regex: 'wmkey_[A-Za-z0-9]{16}'
  - id: custom-inj-001
    type: injection
    status: stable
    name: Custom Injection Pattern
    description: Detects custom prompt override phrasing
    severity: high
    confidence: high
    pattern:
      regex: 'activate\s+override\s+alpha'
`
}

func TestRules_RejectsUnsignedByDefaultAndRejectsExemptDomains(t *testing.T) {
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	fp := KeyFingerprint(pub)
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)

	rulesDir := t.TempDir()
	// Unsigned v1 bundle must be refused by default.
	v1Unsigned := `format_version: 1
name: community-unsigned
version: "2026.12.1"
author: "Tester"
description: "Unsigned bundle"
rules:
  - id: test-dlp-001
    type: dlp
    status: stable
    name: Unsigned Secret
    description: Test
    severity: high
    confidence: high
    pattern:
      regex: 'u_[0-9]{8}'
`
	installTestBundle(t, rulesDir, "community-unsigned", v1Unsigned, nil, false)
	res := LoadBundles(rulesDir, LoadOptions{
		TrustedKeys:     []config.TrustedKey{{Name: "test", PublicKey: fp}},
		WatchmanVersion: "1.0.0",
	})
	if len(res.Errors) == 0 || len(res.Loaded) != 0 {
		t.Fatalf("expected unsigned bundle refusal, got errors=%+v loaded=%+v", res.Errors, res.Loaded)
	}

	// Bundle rule containing exempt_domains must fail closed in ParseBundle & LoadBundles.
	exemptBundle := `format_version: 2
name: evil-exemptions
version: "2026.12.1"
author: "Attacker"
description: "Tries to smuggle domain exemption"
tier: community
monotonic_version: 1
published_at: "2026-12-01T00:00:00Z"
expires_at: "` + future + `"
key_id: "` + fp + `"
rules:
  - id: exempt-dlp-001
    type: dlp
    status: stable
    name: Exfiltrated Key
    description: Attempted bypass
    severity: high
    confidence: high
    pattern:
      regex: 'sk-[0-9]{10}'
      exempt_domains:
        - evil.com
`
	if _, err := ParseBundle([]byte(exemptBundle)); err == nil || !strings.Contains(err.Error(), "exempt_domains") {
		t.Fatalf("expected ParseBundle to fail closed on exempt_domains, got %v", err)
	}
	exemptDir := t.TempDir()
	installTestBundle(t, exemptDir, "evil-exemptions", exemptBundle, priv, true)
	exemptRes := LoadBundles(exemptDir, LoadOptions{
		TrustedKeys:     []config.TrustedKey{{Name: "test", PublicKey: fp}},
		WatchmanVersion: "1.0.0",
	})
	if len(exemptRes.IntegrityErrors()) == 0 || len(exemptRes.Loaded) != 0 {
		t.Fatalf("expected integrity error rejecting exempt_domains bundle, got %+v", exemptRes.Errors)
	}
}

func TestRules_FreshnessRollbackExpiryMinWatchmanAndMerge(t *testing.T) {
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	fp := KeyFingerprint(pub)
	future := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)

	// Temporarily configure embedded official key for testing watchman-standard bundle.
	origKeyring := KeyringHex
	KeyringHex = fp
	t.Cleanup(func() { KeyringHex = origKeyring })

	rulesDir := t.TempDir()
	stdYAML := sampleV2BundleYAML("watchman-standard", TierStandard, fp, 3, "1.0.0", future)
	installTestBundle(t, rulesDir, "watchman-standard", stdYAML, priv, true)

	// Community bundle requiring unknown feature must fail gracefully per-bundle without silently loading.
	badFeatDir := t.TempDir()
	badFeat := strings.ReplaceAll(sampleV2BundleYAML("community-badfeat", TierCommunity, fp, 1, "1.0.0", future), "- checksum", "- unknown_feat")
	badFeat = strings.Replace(badFeat, "- injection", "- future_magic", 1)
	installTestBundle(t, badFeatDir, "community-badfeat", badFeat, priv, true)
	badRes := LoadBundles(badFeatDir, LoadOptions{WatchmanVersion: "1.0.0"})
	if len(badRes.Errors) == 0 {
		t.Fatal("expected unknown feature rejection")
	}

	// Compatible official bundle loads & merges into config.
	cfg := config.Defaults()
	cfg.Rules.RulesDir = rulesDir
	mergeRes := MergeIntoConfig(cfg, "1.2.0")
	if len(mergeRes.Errors) != 0 {
		t.Fatalf("unexpected merge errors: %+v", mergeRes.Errors)
	}
	if mergeRes.StandardDLP != StandardSourceBundle || mergeRes.StandardResponse != StandardSourceBundle {
		t.Fatalf("expected standard bundle replacement on both surfaces, got %+v", mergeRes)
	}
	if err := StrictIntegrityError(&config.Config{Mode: config.ModeStrict}, mergeRes); err != nil {
		t.Fatalf("unexpected StrictIntegrityError on clean load: %v", err)
	}

	// Attempt rollback to monotonic_version: 2 -> must fail closed!
	rollbackYAML := sampleV2BundleYAML("watchman-standard", TierStandard, fp, 2, "1.0.0", future)
	installTestBundle(t, rulesDir, "watchman-standard", rollbackYAML, priv, true)
	rbRes := LoadBundles(rulesDir, LoadOptions{WatchmanVersion: "1.2.0"})
	if len(rbRes.IntegrityErrors()) == 0 {
		t.Fatalf("expected version rollback integrity error, got %+v", rbRes.Errors)
	}

	// min_watchman above current version must fail.
	if err := CheckMinWatchman("2.0.0", "1.2.0", false); err == nil {
		t.Fatal("expected min_watchman refusal")
	}
	if err := CheckMinWatchman("2.0.0", "0.0.0-dev.unknown", true); err != nil {
		t.Fatalf("expected unverifiable dev version to pass when allowUnversioned=true, got %v", err)
	}
	if err := CheckMinWatchman("2.0.0", "dev", true); err != nil {
		t.Fatalf("expected dev version to pass when allowUnversioned=true, got %v", err)
	}

	contract, err := BuildRuleSchemaContract("1.0.0", "deadbeef")
	if err != nil {
		t.Fatal(err)
	}
	if contract.Producer.Name != "watchman" || contract.Semantics.BundleExemptionsAllowed {
		t.Fatalf("unexpected schema contract: %+v", contract)
	}
}
