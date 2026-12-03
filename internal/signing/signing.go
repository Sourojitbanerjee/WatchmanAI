// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package signing provides Ed25519 key generation, purpose-bound keyfile
// encoding/decoding, signature generation, and TOCTOU-resistant file verification.
package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// SigExtension is the default detached signature extension.
const SigExtension = ".sig"

const (
	publicKeyHeader        = "watchman-ed25519-public-v1"
	privateKeyHeader       = "watchman-ed25519-private-v1"
	privateKeyFileMaxBytes = 16 * 1024
)

type jsonKeyFile struct {
	SchemaVersion int    `json:"schema_version"`
	Purpose       string `json:"purpose"`
	Private       string `json:"private"`
	Public        string `json:"public"`
}

// GenerateKeyPair generates an Ed25519 key pair using crypto/rand.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ed25519 key pair: %w", err)
	}
	return pub, priv, nil
}

// SignBytes signs arbitrary data using privKey after verifying seed consistency.
func SignBytes(data []byte, privKey ed25519.PrivateKey) ([]byte, error) {
	if err := ValidatePrivateKeyConsistency(privKey); err != nil {
		return nil, err
	}
	return ed25519.Sign(privKey, data), nil
}

// SignFile reads path and computes a detached Ed25519 signature.
func SignFile(path string, privKey ed25519.PrivateKey) ([]byte, error) {
	if err := ValidatePrivateKeyConsistency(privKey); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading file to sign: %w", err)
	}
	return ed25519.Sign(privKey, data), nil
}

// VerifyFile verifies path against its detached signature (default path + ".sig").
func VerifyFile(path, sigPath string, pubKey ed25519.PublicKey) error {
	_, err := LoadAndVerifyFile(path, sigPath, pubKey)
	return err
}

// LoadAndVerifyFile verifies a file against its detached signature once in memory
// and returns the verified bytes to avoid post-verification TOCTOU races.
func LoadAndVerifyFile(path, sigPath string, pubKey ed25519.PublicKey) ([]byte, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: got %d, want %d", len(pubKey), ed25519.PublicKeySize)
	}
	if sigPath == "" {
		sigPath = path + SigExtension
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading file to verify: %w", err)
	}
	sig, err := LoadSignature(sigPath)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pubKey, data, sig) {
		return nil, fmt.Errorf("signature verification failed")
	}
	return data, nil
}

// SaveSignature atomically writes a base64-encoded signature with mode 0o644.
func SaveSignature(sig []byte, path string) error {
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature length: got %d, want %d", len(sig), ed25519.SignatureSize)
	}
	encoded := base64.StdEncoding.EncodeToString(sig) + "\n"
	return atomicfile.Write(filepath.Clean(path), []byte(encoded), 0o644)
}

// LoadSignature reads and base64-decodes a detached Ed25519 signature file.
func LoadSignature(path string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading signature: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("decoding signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid signature length: got %d, want %d", len(sig), ed25519.SignatureSize)
	}
	return sig, nil
}

// EncodePublicKey serializes a public key in Watchman's versioned text format.
func EncodePublicKey(key ed25519.PublicKey) string {
	return publicKeyHeader + "\n" + base64.StdEncoding.EncodeToString(key) + "\n"
}

// PublicKeyHexFromPrivateKey derives the raw public key embedded in priv and
// encodes it as 64 lowercase hex characters.
func PublicKeyHexFromPrivateKey(priv ed25519.PrivateKey) (string, error) {
	if err := ValidatePrivateKeyConsistency(priv); err != nil {
		return "", err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("failed to derive Ed25519 public key")
	}
	return hex.EncodeToString(pub), nil
}

// SavePublicKeyHexFromPrivateKey atomically writes the 64-char hex public key.
func SavePublicKeyHexFromPrivateKey(priv ed25519.PrivateKey, path string, perm os.FileMode) error {
	pubHex, err := PublicKeyHexFromPrivateKey(priv)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Clean(path), []byte(pubHex+"\n"), perm)
}

// DecodePublicKey decodes a versioned Watchman public key string.
func DecodePublicKey(encoded string) (ed25519.PublicKey, error) {
	lines := strings.SplitN(strings.TrimSpace(encoded), "\n", 2)
	if len(lines) != 2 || lines[0] != publicKeyHeader {
		return nil, fmt.Errorf("invalid public key format (expected %s header)", publicKeyHeader)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil {
		return nil, fmt.Errorf("decoding public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: got %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePublicKey decodes either Watchman's versioned format or raw 64-char hex.
func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, fmt.Errorf("public key is empty")
	}
	if versionedKey, versionedErr := DecodePublicKey(trimmed); versionedErr == nil {
		return versionedKey, nil
	} else {
		raw, hexErr := hex.DecodeString(trimmed)
		if hexErr != nil {
			return nil, fmt.Errorf("invalid public key: %w", versionedErr)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid public key length: got %d, want %d", len(raw), ed25519.PublicKeySize)
		}
		return ed25519.PublicKey(raw), nil
	}
}

// ValidatePrivateKeyConsistency re-derives the public half from priv.Seed()
// and verifies it matches the stored public half. Rejects all-zero and
// tampered private keys.
func ValidatePrivateKeyConsistency(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid private key length: got %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	if !bytes.Equal(derived[ed25519.SeedSize:], priv[ed25519.SeedSize:]) {
		return errors.New("private key seed does not derive its stored public half (corrupt or degenerate key)")
	}
	return nil
}

// EncodePrivateKey serializes a private key in Watchman's legacy two-line format.
func EncodePrivateKey(key ed25519.PrivateKey) string {
	return privateKeyHeader + "\n" + base64.StdEncoding.EncodeToString(key) + "\n"
}

// EncodePrivateKeyJSON serializes a purpose-bound JSON private key artifact.
func EncodePrivateKeyJSON(key ed25519.PrivateKey, purpose KeyPurpose) ([]byte, error) {
	if err := purpose.Validate(); err != nil {
		return nil, err
	}
	pubHex, err := PublicKeyHexFromPrivateKey(key)
	if err != nil {
		return nil, err
	}
	payload := jsonKeyFile{
		SchemaVersion: 1,
		Purpose:       purpose.String(),
		Private:       hex.EncodeToString(key),
		Public:        pubHex,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// SavePrivateKeyJSON atomically writes a purpose-bound private key with mode 0o600.
func SavePrivateKeyJSON(key ed25519.PrivateKey, purpose KeyPurpose, path string) error {
	data, err := EncodePrivateKeyJSON(key, purpose)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Clean(path), data, 0o600)
}

// DecodePrivateKey decodes either the two-line format or purpose-bound JSON.
func DecodePrivateKey(encoded string) (ed25519.PrivateKey, error) {
	return decodePrivateKeyForPurpose(encoded, "")
}

// DecodePrivateKeyForPurpose decodes a key and validates its purpose when JSON-encoded.
func DecodePrivateKeyForPurpose(encoded string, expectedPurpose KeyPurpose) (ed25519.PrivateKey, error) {
	return decodePrivateKeyForPurpose(encoded, expectedPurpose)
}

// DecodePrivateKeyForPurposeStrict requires a purpose-bound JSON keyfile matching expectedPurpose.
func DecodePrivateKeyForPurposeStrict(encoded string, expectedPurpose KeyPurpose) (ed25519.PrivateKey, error) {
	if err := expectedPurpose.Validate(); err != nil {
		return nil, err
	}
	if trimmed := strings.TrimSpace(encoded); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("purpose-bound JSON private key required; legacy key format has no purpose metadata")
	}
	return decodePrivateKeyForPurpose(encoded, expectedPurpose)
}

func decodePrivateKeyForPurpose(encoded string, expectedPurpose KeyPurpose) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return decodePrivateKeyJSON([]byte(trimmed), expectedPurpose)
	}
	lines := strings.SplitN(trimmed, "\n", 2)
	if len(lines) != 2 || lines[0] != privateKeyHeader {
		return nil, fmt.Errorf("invalid private key format (expected %s header or JSON keyfile)", privateKeyHeader)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil {
		return nil, fmt.Errorf("decoding private key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key length: got %d, want %d", len(raw), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(raw)
	if err := ValidatePrivateKeyConsistency(priv); err != nil {
		return nil, err
	}
	return priv, nil
}

func decodePrivateKeyJSON(data []byte, expectedPurpose KeyPurpose) (ed25519.PrivateKey, error) {
	if err := jsonscan.RejectNonCanonicalFields(data, new(jsonKeyFile)); err != nil {
		return nil, fmt.Errorf("decoding JSON private key file: %w", err)
	}
	var kf jsonKeyFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&kf); err != nil {
		return nil, fmt.Errorf("decoding JSON private key file: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("decoding JSON private key file: trailing data after key object")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decoding JSON private key file: %w", err)
	}
	if kf.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported JSON key file schema_version %d (expected 1)", kf.SchemaVersion)
	}
	if expectedPurpose != "" && KeyPurpose(kf.Purpose) != expectedPurpose {
		return nil, fmt.Errorf("JSON key file purpose mismatch: file=%q expected=%q", kf.Purpose, expectedPurpose)
	}
	if kf.Private == "" {
		return nil, fmt.Errorf("JSON key file missing private field")
	}
	privBytes, err := hex.DecodeString(kf.Private)
	if err != nil {
		return nil, fmt.Errorf("decoding JSON key file private hex: %w", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("JSON key file private key has wrong size: got %d, want %d", len(privBytes), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(privBytes)
	if err := ValidatePrivateKeyConsistency(priv); err != nil {
		return nil, err
	}
	if kf.Public != "" {
		pubBytes, pubErr := hex.DecodeString(kf.Public)
		if pubErr != nil {
			return nil, fmt.Errorf("decoding JSON key file public hex: %w", pubErr)
		}
		if len(pubBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("JSON key file public key has wrong size: got %d, want %d", len(pubBytes), ed25519.PublicKeySize)
		}
		derivedPub, ok := priv.Public().(ed25519.PublicKey)
		if !ok || !bytes.Equal(derivedPub, pubBytes) {
			return nil, fmt.Errorf("JSON key file private key does not match public key")
		}
	}
	return priv, nil
}

// SavePublicKey atomically writes an encoded public key with mode 0o644.
func SavePublicKey(key ed25519.PublicKey, path string) error {
	return atomicfile.Write(filepath.Clean(path), []byte(EncodePublicKey(key)), 0o644)
}

// SavePrivateKey atomically writes an encoded legacy private key with mode 0o600.
func SavePrivateKey(key ed25519.PrivateKey, path string) error {
	return atomicfile.Write(filepath.Clean(path), []byte(EncodePrivateKey(key)), 0o600)
}

// LoadPublicKeyFile reads a Watchman versioned public key file.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading public key: %w", err)
	}
	return DecodePublicKey(string(data))
}

// LoadPublicKey resolves an inline key literal or reads a public key file.
func LoadPublicKey(pathOrValue string) (ed25519.PublicKey, error) {
	return loadPublicKey(pathOrValue, func(input string) (string, error) {
		cleanPath := filepath.Clean(input)
		_, err := os.Stat(cleanPath)
		return cleanPath, err
	})
}

// LoadPublicKeyAsOpened resolves symlink targets like OS file reads while
// still letting inline literal keys take precedence over filesystem lookups.
func LoadPublicKeyAsOpened(pathOrValue string) (ed25519.PublicKey, error) {
	return loadPublicKey(pathOrValue, filepath.EvalSymlinks)
}

func loadPublicKey(pathOrValue string, resolve func(string) (string, error)) (ed25519.PublicKey, error) {
	input := strings.TrimSpace(pathOrValue)
	if input == "" {
		return nil, fmt.Errorf("public key is empty")
	}
	if key, err := ParsePublicKey(input); err == nil {
		return key, nil
	}
	filePath, err := resolve(input)
	if err == nil {
		data, readErr := os.ReadFile(filepath.Clean(filePath))
		if readErr != nil {
			return nil, fmt.Errorf("reading public key: %w", readErr)
		}
		key, parseErr := ParsePublicKey(string(data))
		if parseErr != nil {
			return nil, fmt.Errorf("parsing public key file: %w", parseErr)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading public key: %w", err)
	}
	if strings.ContainsAny(input, "/\\") || strings.HasPrefix(input, ".") || filepath.Ext(input) != "" {
		return nil, fmt.Errorf("reading public key file %s: %w", filepath.Clean(input), os.ErrNotExist)
	}
	return ParsePublicKey(input)
}

// LoadPrivateKeyFile securely loads a bounded private key file.
func LoadPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	return loadPrivateKeyFileForPurpose(path, "")
}

// LoadPrivateKeyFileForPurpose securely loads a private key and validates JSON purpose metadata.
func LoadPrivateKeyFileForPurpose(path string, expectedPurpose KeyPurpose) (ed25519.PrivateKey, error) {
	return loadPrivateKeyFileForPurpose(path, expectedPurpose)
}

// LoadPrivateKeyFileForPurposeStrict securely loads a JSON purpose-bound private key
// and refuses legacy header-only keys lacking purpose bindings.
func LoadPrivateKeyFileForPurposeStrict(path string, expectedPurpose KeyPurpose) (ed25519.PrivateKey, error) {
	return readAndDecodePrivateKeyFile(path, func(encoded string) (ed25519.PrivateKey, error) {
		return DecodePrivateKeyForPurposeStrict(encoded, expectedPurpose)
	})
}

func loadPrivateKeyFileForPurpose(path string, expectedPurpose KeyPurpose) (ed25519.PrivateKey, error) {
	return readAndDecodePrivateKeyFile(path, func(encoded string) (ed25519.PrivateKey, error) {
		return DecodePrivateKeyForPurpose(encoded, expectedPurpose)
	})
}

func readAndDecodePrivateKeyFile(path string, decode func(string) (ed25519.PrivateKey, error)) (ed25519.PrivateKey, error) {
	data, err := securefile.Read(path, securefile.Options{
		MaxBytes:        privateKeyFileMaxBytes,
		DisallowedPerms: 0o037,
	})
	if err != nil {
		return nil, fmt.Errorf("reading private key: %w", err)
	}
	return decode(string(data))
}
