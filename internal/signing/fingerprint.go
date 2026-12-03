// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// FingerprintAlgorithm names the digest algorithm used for public key fingerprints.
const FingerprintAlgorithm = "sha256"

const (
	fingerprintAlgorithmPrefix = FingerprintAlgorithm + ":"
	sha256DigestHexLen         = 64
)

var (
	// ErrFingerprintMismatch indicates that a public key did not match the expected fingerprint.
	ErrFingerprintMismatch = errors.New("fingerprint mismatch")
	// ErrFingerprintFormat indicates an invalid fingerprint string.
	ErrFingerprintFormat = errors.New("malformed fingerprint")
	// ErrFingerprintLength indicates a non-32-byte Ed25519 public key.
	ErrFingerprintLength = errors.New("invalid public key length for fingerprint")
)

// Fingerprint computes the canonical "sha256:<hex>" digest over the raw 32-byte public key.
func Fingerprint(pubKey []byte) (string, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: got %d bytes, want %d",
			ErrFingerprintLength, len(pubKey), ed25519.PublicKeySize)
	}
	digest := sha256.Sum256(pubKey)
	return fingerprintAlgorithmPrefix + hex.EncodeToString(digest[:]), nil
}

// ParseFingerprint parses and normalizes a "sha256:<64-hex>" key fingerprint.
func ParseFingerprint(s string) (algorithm, hexDigest string, err error) {
	idx := strings.IndexByte(s, ':')
	if idx < 0 {
		return "", "", fmt.Errorf("%w: missing algorithm prefix", ErrFingerprintFormat)
	}
	algorithm = s[:idx]
	hexDigest = s[idx+1:]
	if algorithm == "" {
		return "", "", fmt.Errorf("%w: empty algorithm", ErrFingerprintFormat)
	}
	if hexDigest == "" {
		return "", "", fmt.Errorf("%w: empty digest", ErrFingerprintFormat)
	}
	if algorithm != FingerprintAlgorithm {
		return "", "", fmt.Errorf("%w: unsupported algorithm %q", ErrFingerprintFormat, algorithm)
	}
	digestBytes, decErr := hex.DecodeString(hexDigest)
	if decErr != nil {
		return "", "", fmt.Errorf("%w: invalid hex in digest: %w", ErrFingerprintFormat, decErr)
	}
	if len(digestBytes) != sha256.Size {
		return "", "", fmt.Errorf("%w: digest length %d hex chars, want %d",
			ErrFingerprintFormat, len(hexDigest), sha256DigestHexLen)
	}
	return algorithm, hex.EncodeToString(digestBytes), nil
}

// VerifyFingerprint compares pubKey against expected in constant time.
func VerifyFingerprint(pubKey []byte, expected string) error {
	_, expectedHex, err := ParseFingerprint(expected)
	if err != nil {
		return err
	}
	computed, err := Fingerprint(pubKey)
	if err != nil {
		return err
	}
	computedHex := computed[len(fingerprintAlgorithmPrefix):]
	expectedBytes, _ := hex.DecodeString(expectedHex)
	computedBytes, _ := hex.DecodeString(computedHex)
	if subtle.ConstantTimeCompare(expectedBytes, computedBytes) != 1 {
		return fmt.Errorf("%w: got %s, want %s", ErrFingerprintMismatch, computed, expected)
	}
	return nil
}
