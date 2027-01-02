// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package pqcrypto

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestHybridKEMSealOpenBothProfiles(t *testing.T) {
	t.Parallel()
	plaintext := []byte("watchman confidential forensic evidence archive payload")
	for _, prof := range []string{KEMProfileMLKEM768X25519, KEMProfileMLKEM1024P384} {
		t.Run(prof, func(t *testing.T) {
			pub, priv, err := GenerateHybridKEMKeyPair(prof)
			if err != nil {
				t.Fatalf("GenerateHybridKEMKeyPair: %v", err)
			}
			env, err := Seal(pub, plaintext, "evidence-bundle")
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			got, err := Open(priv, env)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("plaintext mismatch")
			}

			// Context mismatch fails closed.
			badCtx := env
			badCtx.Context = "wrong-context"
			if _, err := Open(priv, badCtx); err == nil {
				t.Fatalf("expected context mismatch failure")
			}

			// Bit-flip in ciphertext fails closed (AEAD tag check).
			ct, _ := base64.StdEncoding.DecodeString(env.Ciphertext)
			ct[len(ct)-1] ^= 0x01
			badCT := env
			badCT.Ciphertext = base64.StdEncoding.EncodeToString(ct)
			if _, err := Open(priv, badCT); err == nil {
				t.Fatalf("expected tampered ciphertext failure")
			}
		})
	}
}

func TestSLHDSARoundTripAndTamperRejection(t *testing.T) {
	t.Parallel()
	pub, priv, err := SLHDSAGenerateKey()
	if err != nil {
		t.Fatalf("SLHDSAGenerateKey: %v", err)
	}
	msg := []byte("verifiable security receipt payload")
	ctx := []byte("watchman-test")
	sig, err := SLHDSASign(priv, msg, ctx, true)
	if err != nil {
		t.Fatalf("SLHDSASign: %v", err)
	}
	if !SLHDSAVerify(pub, msg, ctx, sig) {
		t.Fatalf("valid SLH-DSA signature failed verification")
	}
	// Deterministic mode must reproduce identical signature bytes.
	sig2, err := SLHDSASign(priv, msg, ctx, true)
	if err != nil || !bytes.Equal(sig, sig2) {
		t.Fatalf("deterministic SLH-DSA signing did not match")
	}
	// Reject wrong message, wrong context, and bit-flipped signature.
	if SLHDSAVerify(pub, []byte("tampered"), ctx, sig) {
		t.Fatalf("accepted tampered message")
	}
	if SLHDSAVerify(pub, msg, []byte("wrong-ctx"), sig) {
		t.Fatalf("accepted wrong context")
	}
	badSig := append([]byte(nil), sig...)
	badSig[len(badSig)/2] ^= 0x80
	if SLHDSAVerify(pub, msg, ctx, badSig) {
		t.Fatalf("accepted bit-flipped SLH-DSA signature")
	}
}

func TestHybridDualSignatureANDSemantics(t *testing.T) {
	t.Parallel()
	pub, priv, err := GenerateHybridSigKeyPair()
	if err != nil {
		t.Fatalf("GenerateHybridSigKeyPair: %v", err)
	}
	data := []byte("watchman v0.2.0 release manifest bytes")
	sig, err := SignHybrid(priv, data, "release")
	if err != nil {
		t.Fatalf("SignHybrid: %v", err)
	}
	if err := VerifyHybrid(pub, data, sig); err != nil {
		t.Fatalf("VerifyHybrid: %v", err)
	}
	// Corrupt only Ed25519 signature -> must FAIL even though SLH-DSA is valid.
	edRaw, _ := base64.StdEncoding.DecodeString(sig.Ed25519Sig)
	edRaw[0] ^= 0x01
	badEd := sig
	badEd.Ed25519Sig = base64.StdEncoding.EncodeToString(edRaw)
	if err := VerifyHybrid(pub, data, badEd); err == nil {
		t.Fatalf("expected failure when only Ed25519 is corrupted")
	}
	// Corrupt only SLH-DSA signature -> must FAIL even though Ed25519 is valid.
	pqRaw, _ := base64.StdEncoding.DecodeString(sig.SLHDSASig)
	pqRaw[100] ^= 0x01
	badPQ := sig
	badPQ.SLHDSASig = base64.StdEncoding.EncodeToString(pqRaw)
	if err := VerifyHybrid(pub, data, badPQ); err == nil {
		t.Fatalf("expected failure when only SLH-DSA is corrupted")
	}
}
