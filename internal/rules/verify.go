// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	TrustTierOfficial   = "official"
	TrustTierThirdParty = "third-party"
	TrustTierUnsigned   = "unsigned"

	bundleFilename = "bundle.yaml"
)

// VerifyResult describes a verified bundle signature trust tier and signer hex key.
type VerifyResult struct {
	Tier              string
	SignerFingerprint string
}

// TrustPolicy specifies verification trust anchors and unsigned fallback policy.
// AllowUnsigned defaults to false so unverified/unsigned bundles fail closed.
type TrustPolicy struct {
	TrustedKeys       []config.TrustedKey
	TrustEmbeddedKeys bool
	AllowUnsigned     bool
}

// DefaultTrustPolicy returns Watchman's fail-closed default signature policy.
func DefaultTrustPolicy(trustedKeys []config.TrustedKey) TrustPolicy {
	return TrustPolicy{
		TrustedKeys:       trustedKeys,
		TrustEmbeddedKeys: true,
		AllowUnsigned:     false,
	}
}

// VerifyBundleSignature verifies bundleDir/bundle.yaml against its detached signature.
func VerifyBundleSignature(bundleDir string, trustedKeys []config.TrustedKey) (*VerifyResult, error) {
	return VerifyBundleSignatureWithPolicy(bundleDir, DefaultTrustPolicy(trustedKeys))
}

// VerifyBundleSignatureWithPolicy verifies bundleDir/bundle.yaml with policy.
func VerifyBundleSignatureWithPolicy(bundleDir string, policy TrustPolicy) (*VerifyResult, error) {
	bundlePath := filepath.Join(bundleDir, bundleFilename)
	sigPath := bundlePath + signing.SigExtension
	data, err := os.ReadFile(filepath.Clean(bundlePath))
	if err != nil {
		return nil, fmt.Errorf("reading bundle: %w", err)
	}
	sig, err := signing.LoadSignature(sigPath)
	if err != nil {
		return nil, fmt.Errorf("loading bundle signature: %w", err)
	}
	return VerifyBundleSignatureBytes(data, sig, policy)
}

// VerifyBundleSignatureBytes verifies pre-read bundle bytes against sig and policy.
func VerifyBundleSignatureBytes(data, sig []byte, policy TrustPolicy) (*VerifyResult, error) {
	return findSigner(data, sig, policy)
}

// CheckSignerPinning verifies signer continuity unless allowRotation permits rotation.
func CheckSignerPinning(pinnedFP, currentFP string, allowRotation bool) error {
	if pinnedFP == currentFP {
		return nil
	}
	if allowRotation {
		return nil
	}
	return fmt.Errorf("signer fingerprint mismatch: pinned %q, got %q (use --allow-key-rotation to permit key changes)", pinnedFP, currentFP)
}

// VerifyIntegrity verifies an installed bundle directory using DefaultTrustPolicy.
func VerifyIntegrity(bundleDir string, unsigned bool, signerFP, expectedSHA256 string, trustedKeys []config.TrustedKey) error {
	return VerifyIntegrityWithPolicy(bundleDir, unsigned, signerFP, expectedSHA256, DefaultTrustPolicy(trustedKeys))
}

// VerifyIntegrityWithPolicy verifies bundle integrity using an explicit TrustPolicy.
func VerifyIntegrityWithPolicy(bundleDir string, unsigned bool, signerFP, expectedSHA256 string, policy TrustPolicy) error {
	bundlePath := filepath.Join(bundleDir, bundleFilename)
	if unsigned {
		return verifyUnsignedIntegrity(bundlePath, signerFP, expectedSHA256, policy.AllowUnsigned)
	}
	return verifySignedIntegrity(bundleDir, signerFP, expectedSHA256, policy)
}

// VerifyIntegrityBytes verifies pre-read bundle bytes using DefaultTrustPolicy.
func VerifyIntegrityBytes(data []byte, bundleDir string, unsigned bool, signerFP, expectedSHA256 string, trustedKeys []config.TrustedKey) error {
	return VerifyIntegrityBytesWithPolicy(data, bundleDir, unsigned, signerFP, expectedSHA256, DefaultTrustPolicy(trustedKeys))
}

// VerifyIntegrityBytesWithPolicy verifies pre-read bundle bytes against detached signature,
// trusted keys, pinned signer fingerprint, and optional SHA-256 digest.
func VerifyIntegrityBytesWithPolicy(data []byte, bundleDir string, unsigned bool, signerFP, expectedSHA256 string, policy TrustPolicy) error {
	if unsigned {
		return verifyUnsignedIntegrityBytes(data, signerFP, expectedSHA256, policy.AllowUnsigned)
	}
	if expectedSHA256 != "" {
		hash := sha256.Sum256(data)
		actual := hex.EncodeToString(hash[:])
		if actual != expectedSHA256 {
			return fmt.Errorf("integrity check: SHA-256 mismatch: expected %q, got %q", expectedSHA256, actual)
		}
	}
	sigPath := filepath.Join(bundleDir, bundleFilename) + signing.SigExtension
	sig, err := signing.LoadSignature(sigPath)
	if err != nil {
		return fmt.Errorf("integrity check: loading signature: %w", err)
	}
	result, err := findSigner(data, sig, policy)
	if err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	if result.SignerFingerprint != signerFP {
		return fmt.Errorf("integrity check: signer fingerprint %q does not match expected %q", result.SignerFingerprint, signerFP)
	}
	return nil
}

func findSigner(data, sig []byte, policy TrustPolicy) (*VerifyResult, error) {
	if policy.TrustEmbeddedKeys {
		for _, key := range EmbeddedKeyring() {
			if ed25519.Verify(key, data, sig) {
				return &VerifyResult{
					Tier:              TrustTierOfficial,
					SignerFingerprint: KeyFingerprint(key),
				}, nil
			}
		}
	}
	for i, tk := range policy.TrustedKeys {
		if strings.TrimSpace(tk.Name) == "" {
			return nil, fmt.Errorf("bundle signature: trusted key %d name is empty", i)
		}
		if len(tk.PublicKey) != ed25519.PublicKeySize*2 {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key must be exactly 64 hex chars", i, tk.Name)
		}
		if tk.PublicKey != strings.ToLower(tk.PublicKey) {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key must be lowercase hex", i, tk.Name)
		}
		raw, err := hex.DecodeString(tk.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key invalid hex: %w", i, tk.Name, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key must decode to 32 bytes", i, tk.Name)
		}
		key := ed25519.PublicKey(raw)
		if ed25519.Verify(key, data, sig) {
			return &VerifyResult{
				Tier:              TrustTierThirdParty,
				SignerFingerprint: KeyFingerprint(key),
			}, nil
		}
	}
	return nil, fmt.Errorf("bundle signature: no matching signer found")
}

func verifySignedIntegrity(bundleDir, signerFP, expectedSHA256 string, policy TrustPolicy) error {
	bundlePath := filepath.Join(bundleDir, bundleFilename)
	data, err := ReadBundleFile(bundlePath)
	if err != nil {
		return fmt.Errorf("integrity check: reading bundle: %w", err)
	}
	return VerifyIntegrityBytesWithPolicy(data, bundleDir, false, signerFP, expectedSHA256, policy)
}

func verifyUnsignedIntegrity(bundlePath, signerFP, expectedSHA256 string, allowUnsigned bool) error {
	data, err := ReadBundleFile(bundlePath)
	if err != nil {
		return fmt.Errorf("integrity check: reading bundle: %w", err)
	}
	return verifyUnsignedIntegrityBytes(data, signerFP, expectedSHA256, allowUnsigned)
}

func verifyUnsignedIntegrityBytes(data []byte, signerFP, expectedSHA256 string, allowUnsigned bool) error {
	if !allowUnsigned {
		return fmt.Errorf("integrity check: unsigned bundles are disabled by policy (cryptographic signature required)")
	}
	if signerFP != "" {
		return fmt.Errorf("integrity check: unsigned bundle must not have a signer fingerprint")
	}
	if expectedSHA256 == "" {
		return fmt.Errorf("integrity check: missing SHA-256 for unsigned bundle")
	}
	hash := sha256.Sum256(data)
	actual := hex.EncodeToString(hash[:])
	if actual != expectedSHA256 {
		return fmt.Errorf("integrity check: SHA-256 mismatch: expected %q, got %q", expectedSHA256, actual)
	}
	return nil
}
