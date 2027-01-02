// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package pqcrypto provides standards-based hybrid post-quantum cryptography
// built solely on Go 1.26's standard library (zero external dependencies):
//   - RFC 9180 HPKE hybrid KEMs: ML-KEM-768+X25519 (SHAKE256/AES-256-GCM) and
//     ML-KEM-1024+P-384 (HKDF-SHA384/AES-256-GCM)
//   - FIPS 205 SLH-DSA-SHAKE-128f stateless hash-based signatures (pure Go over
//     crypto/sha3 SHAKE256)
//   - Dual-signature hybrid envelopes requiring BOTH Ed25519 AND SLH-DSA over
//     a domain-separated SHA3-256 || SHA-256 digest
package pqcrypto

import (
	"crypto/hpke"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// KEMProfileMLKEM768X25519 combines FIPS 203 ML-KEM-768 with X25519 via RFC 9180 HPKE.
	KEMProfileMLKEM768X25519 = "mlkem768-x25519-shake256-aes256gcm"
	// KEMProfileMLKEM1024P384 combines FIPS 203 ML-KEM-1024 with NIST P-384 via RFC 9180 HPKE.
	KEMProfileMLKEM1024P384 = "mlkem1024-p384-hkdfsha384-aes256gcm"
	// SealedSchema identifies a Watchman hybrid post-quantum sealed payload envelope.
	SealedSchema = "watchman.pq-sealed/v1"
	sealInfoTag  = "watchman-pq-seal-v1"
)

// HybridKEMPublicKey stores a portable, base64-encoded hybrid post-quantum HPKE public key.
type HybridKEMPublicKey struct {
	Profile        string `json:"profile"`
	KeyID          string `json:"key_id"`
	PublicKeyBytes string `json:"public_key_b64"`
}

// HybridKEMPrivateKey stores a portable, base64-encoded hybrid post-quantum HPKE private key.
// Always persist with 0600 permissions.
type HybridKEMPrivateKey struct {
	Profile         string `json:"profile"`
	KeyID           string `json:"key_id"`
	PublicKeyBytes  string `json:"public_key_b64"`
	PrivateKeyBytes string `json:"private_key_b64"`
}

// SealedEnvelope holds an RFC 9180 HPKE hybrid-encrypted payload.
type SealedEnvelope struct {
	Schema     string `json:"schema"`
	Profile    string `json:"profile"`
	KeyID      string `json:"key_id"`
	Context    string `json:"context,omitempty"`
	Ciphertext string `json:"ciphertext_b64"`
}

func resolveHPKESuite(profile string) (hpke.KEM, hpke.KDF, hpke.AEAD, error) {
	switch strings.TrimSpace(profile) {
	case "", KEMProfileMLKEM768X25519:
		return hpke.MLKEM768X25519(), hpke.SHAKE256(), hpke.AES256GCM(), nil
	case KEMProfileMLKEM1024P384:
		return hpke.MLKEM1024P384(), hpke.HKDFSHA384(), hpke.AES256GCM(), nil
	default:
		return nil, nil, nil, fmt.Errorf("pqcrypto: unsupported hybrid KEM profile %q", profile)
	}
}

func normalizeKEMProfile(profile string) string {
	p := strings.TrimSpace(profile)
	if p == "" {
		return KEMProfileMLKEM768X25519
	}
	return p
}

// ClearBytes overwrites sensitive byte slices in place.
func ClearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// KeyFingerprint returns a SHA3-256 hex fingerprint truncated cleanly with algorithm prefix.
func KeyFingerprint(pubBytes []byte) string {
	sum := sha3.Sum256(pubBytes)
	return "sha3-256:" + hex.EncodeToString(sum[:16])
}

// GenerateHybridKEMKeyPair creates a fresh hybrid post-quantum HPKE keypair.
func GenerateHybridKEMKeyPair(profile string) (HybridKEMPublicKey, HybridKEMPrivateKey, error) {
	prof := normalizeKEMProfile(profile)
	kem, _, _, err := resolveHPKESuite(prof)
	if err != nil {
		return HybridKEMPublicKey{}, HybridKEMPrivateKey{}, err
	}
	hpkePriv, err := kem.GenerateKey()
	if err != nil {
		return HybridKEMPublicKey{}, HybridKEMPrivateKey{}, err
	}
	hpkePub := hpkePriv.PublicKey()
	pubRaw := hpkePub.Bytes()
	privRaw, err := hpkePriv.Bytes()
	if err != nil {
		return HybridKEMPublicKey{}, HybridKEMPrivateKey{}, err
	}
	defer ClearBytes(privRaw)

	kid := KeyFingerprint(pubRaw)
	pub := HybridKEMPublicKey{
		Profile:        prof,
		KeyID:          kid,
		PublicKeyBytes: base64.StdEncoding.EncodeToString(pubRaw),
	}
	priv := HybridKEMPrivateKey{
		Profile:         prof,
		KeyID:           kid,
		PublicKeyBytes:  pub.PublicKeyBytes,
		PrivateKeyBytes: base64.StdEncoding.EncodeToString(privRaw),
	}
	return pub, priv, nil
}

// Seal encrypts plaintext under pub using RFC 9180 hybrid post-quantum HPKE.
func Seal(pub HybridKEMPublicKey, plaintext []byte, contextLabel string) (SealedEnvelope, error) {
	prof := normalizeKEMProfile(pub.Profile)
	kem, kdf, aead, err := resolveHPKESuite(prof)
	if err != nil {
		return SealedEnvelope{}, err
	}
	pubRaw, err := base64.StdEncoding.DecodeString(pub.PublicKeyBytes)
	if err != nil {
		return SealedEnvelope{}, fmt.Errorf("pqcrypto: decode public key: %w", err)
	}
	hpkePub, err := kem.NewPublicKey(pubRaw)
	if err != nil {
		return SealedEnvelope{}, fmt.Errorf("pqcrypto: invalid hybrid public key: %w", err)
	}
	info := []byte(sealInfoTag + "\x00" + prof + "\x00" + strings.TrimSpace(contextLabel))
	ct, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	if err != nil {
		return SealedEnvelope{}, fmt.Errorf("pqcrypto: hpke seal: %w", err)
	}
	kid := pub.KeyID
	if kid == "" {
		kid = KeyFingerprint(pubRaw)
	}
	return SealedEnvelope{
		Schema:     SealedSchema,
		Profile:    prof,
		KeyID:      kid,
		Context:    strings.TrimSpace(contextLabel),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// Open decrypts and authenticates an RFC 9180 hybrid post-quantum HPKE envelope.
func Open(priv HybridKEMPrivateKey, env SealedEnvelope) ([]byte, error) {
	if env.Schema != SealedSchema {
		return nil, fmt.Errorf("pqcrypto: unsupported sealed schema %q", env.Schema)
	}
	prof := normalizeKEMProfile(env.Profile)
	if normalizeKEMProfile(priv.Profile) != prof {
		return nil, fmt.Errorf("pqcrypto: profile mismatch (%s != %s)", priv.Profile, prof)
	}
	if priv.KeyID != "" && env.KeyID != "" && priv.KeyID != env.KeyID {
		return nil, errors.New("pqcrypto: key_id mismatch")
	}
	kem, kdf, aead, err := resolveHPKESuite(prof)
	if err != nil {
		return nil, err
	}
	privRaw, err := base64.StdEncoding.DecodeString(priv.PrivateKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: decode private key: %w", err)
	}
	defer ClearBytes(privRaw)

	hpkePriv, err := kem.NewPrivateKey(privRaw)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: invalid hybrid private key: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: decode ciphertext: %w", err)
	}
	info := []byte(sealInfoTag + "\x00" + prof + "\x00" + strings.TrimSpace(env.Context))
	pt, err := hpke.Open(hpkePriv, kdf, aead, info, ct)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: hpke open failed (tampered or wrong key): %w", err)
	}
	return pt, nil
}

// MarshalJSONIndent encodes any pqcrypto struct deterministically for file storage.
func MarshalJSONIndent(v any) ([]byte, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
