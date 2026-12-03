// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
)

// DefaultKeyringHex is empty in unbranded source builds; Watchman release builds
// inject official Ed25519 public keys via -ldflags into KeyringHex, or operators
// configure explicit keys via rules.trusted_keys.
var DefaultKeyringHex string

// KeyringHex can be populated at link time via:
//
//	-X github.com/Sourojitbanerjee/WatchmanAI/internal/rules.KeyringHex=<hex>[,<hex>...]
var KeyringHex string

// EmbeddedKeyring decodes unique valid Ed25519 keys from DefaultKeyringHex and KeyringHex.
func EmbeddedKeyring() []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	seen := make(map[string]struct{})
	for _, rawHexList := range []string{DefaultKeyringHex, KeyringHex} {
		for _, part := range strings.Split(rawHexList, ",") {
			h := strings.TrimSpace(part)
			if h == "" {
				continue
			}
			raw, err := hex.DecodeString(h)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				continue
			}
			dedupeKey := string(raw)
			if _, ok := seen[dedupeKey]; ok {
				continue
			}
			seen[dedupeKey] = struct{}{}
			keys = append(keys, ed25519.PublicKey(raw))
		}
	}
	return keys
}

// IsOfficialKey reports whether key is present in the embedded Watchman keyring.
func IsOfficialKey(key ed25519.PublicKey) bool {
	for _, k := range EmbeddedKeyring() {
		if k.Equal(key) {
			return true
		}
	}
	return false
}

// KeyFingerprint returns the 64-char lowercase hex encoding of an Ed25519 public key.
func KeyFingerprint(key ed25519.PublicKey) string {
	return hex.EncodeToString(key)
}
