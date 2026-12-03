// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateSignVerifyAndPurposeBinding(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "rules.key.json")
	pubPath := filepath.Join(dir, "rules.pub")
	if err := SavePrivateKeyJSON(priv, PurposeRulesOfficialSigning, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := SavePublicKey(pub, pubPath); err != nil {
		t.Fatal(err)
	}

	loadedPriv, err := LoadPrivateKeyFileForPurposeStrict(keyPath, PurposeRulesOfficialSigning)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyFileForPurposeStrict(keyPath, PurposeReceiptSigning); err == nil {
		t.Fatal("expected purpose mismatch failure")
	}

	// Legacy format must be refused by strict purpose loader.
	legacyPath := filepath.Join(dir, "legacy.key")
	if err := SavePrivateKey(priv, legacyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyFileForPurposeStrict(legacyPath, PurposeRulesOfficialSigning); err == nil {
		t.Fatal("expected strict loader to reject legacy header key")
	}

	// Sign and verify file + signature roundtrip.
	payloadPath := filepath.Join(dir, "bundle.yaml")
	if err := os.WriteFile(payloadPath, []byte("name: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sig, err := SignFile(payloadPath, loadedPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSignature(sig, payloadPath+SigExtension); err != nil {
		t.Fatal(err)
	}
	loadedPub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	verifiedBytes, err := LoadAndVerifyFile(payloadPath, "", loadedPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(verifiedBytes, []byte("name: test\n")) {
		t.Fatalf("unexpected verified bytes: %q", verifiedBytes)
	}

	// Inline hex public key must take precedence over working-dir files.
	pubHex, err := PublicKeyHexFromPrivateKey(loadedPriv)
	if err != nil {
		t.Fatal(err)
	}
	inlinePub, err := LoadPublicKey(pubHex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inlinePub, loadedPub) {
		t.Fatal("inline hex key did not match loaded public key")
	}

	fp, err := Fingerprint(loadedPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyFingerprint(loadedPub, fp); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFingerprint([]byte{1, 2, 3}, fp); !errors.Is(err, ErrFingerprintLength) {
		t.Fatalf("expected ErrFingerprintLength, got %v", err)
	}
}

func TestValidatePrivateKeyConsistency_RejectsDegenerateAndTampered(t *testing.T) {
	allZero := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	if err := ValidatePrivateKeyConsistency(allZero); err == nil {
		t.Fatal("expected all-zero private key to be rejected")
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append(ed25519.PrivateKey(nil), priv...)
	corrupt[ed25519.SeedSize] ^= 0xFF
	if err := ValidatePrivateKeyConsistency(corrupt); err == nil {
		t.Fatal("expected public-half swap to fail consistency check")
	}

	tamperedJSON := `{"schema_version":1,"purpose":"rules-official-signing","private":"` +
		hex.EncodeToString(priv) + `","public":"` + hex.EncodeToString(make([]byte, 32)) + `"}`
	if _, err := DecodePrivateKeyForPurposeStrict(tamperedJSON, PurposeRulesOfficialSigning); err == nil {
		t.Fatal("expected mismatched public hex in JSON keyfile to fail")
	}
}
