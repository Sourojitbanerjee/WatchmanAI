// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// ErrUntrustedKey indicates a signed receipt whose public key fingerprint is not in
// the verifier's trusted keyset (or no trusted keys were provided).
var ErrUntrustedKey = errors.New("receipt: signing key is not trusted")

// Sign populates signing metadata bound to signing.PurposeReceiptSigning,
// recomputes ReceiptHash, and attaches a domain-separated Ed25519 signature.
func Sign(r *Receipt, priv ed25519.PrivateKey) error {
	if r == nil {
		return fmt.Errorf("%w: nil receipt", ErrMalformedReceipt)
	}
	_, sigPrefix, err := receiptDomainPrefixes(r.SchemaVersion)
	if err != nil {
		return err
	}
	if err := signing.ValidatePrivateKeyConsistency(priv); err != nil {
		return fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("%w: cannot derive public key", ErrSignatureInvalid)
	}
	fp, err := signing.Fingerprint(pub)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}

	r.SigningAlg = SigningAlgEd25519
	r.SigningKeyPurpose = string(signing.PurposeReceiptSigning)
	r.SigningKeyFingerprint = fp
	r.Signature = ""
	if err := r.Rehash(); err != nil {
		return err
	}
	core, err := r.CanonicalCoreBytes()
	if err != nil {
		return err
	}
	preimage := make([]byte, 0, len(sigPrefix)+len(core))
	preimage = append(preimage, sigPrefix...)
	preimage = append(preimage, core...)

	sigBytes, err := signing.SignBytes(preimage, priv)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	r.Signature = base64.StdEncoding.EncodeToString(sigBytes)
	return r.ValidateStructure()
}

// SignWithKeyFile securely reads a purpose-bound JSON private key restricted to
// signing.PurposeReceiptSigning (rejecting legacy or wrong-purpose keys) and signs r.
func SignWithKeyFile(r *Receipt, keyPath string) error {
	priv, err := signing.LoadPrivateKeyFileForPurposeStrict(keyPath, signing.PurposeReceiptSigning)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrWrongKeyPurpose, err)
	}
	return Sign(r, priv)
}

// VerifySignature validates r structurally, enforces signing algorithm and
// receipt-signing purpose binding, matches r.SigningKeyFingerprint against
// trustedKeys, and verifies the Ed25519 signature over canonical signed bytes.
func VerifySignature(r Receipt, trustedKeys ...ed25519.PublicKey) error {
	if err := r.ValidateStructure(); err != nil {
		return err
	}
	if !r.IsSigned() {
		return fmt.Errorf("%w: receipt is unsigned", ErrSignatureInvalid)
	}
	rawSig := r.Signature
	if strings.ContainsAny(rawSig, "\r\n\t ") {
		return fmt.Errorf("%w: non-canonical whitespace in signature", ErrSignatureInvalid)
	}
	sigBytes, err := base64.StdEncoding.Strict().DecodeString(rawSig)
	if err != nil {
		return fmt.Errorf("%w: decoding base64 signature: %v", ErrSignatureInvalid, err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature byte length %d", ErrSignatureInvalid, len(sigBytes))
	}

	var matchedKey ed25519.PublicKey
	for _, pub := range trustedKeys {
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		if err := signing.VerifyFingerprint(pub, r.SigningKeyFingerprint); err == nil {
			matchedKey = pub
			break
		}
	}
	if matchedKey == nil {
		if len(trustedKeys) == 0 {
			return fmt.Errorf("%w: no trusted public keys provided for %s", ErrUntrustedKey, r.SigningKeyFingerprint)
		}
		return fmt.Errorf("%w: key fingerprint %s not in trusted keyset", ErrUntrustedKey, r.SigningKeyFingerprint)
	}

	core, err := r.CanonicalCoreBytes()
	if err != nil {
		return err
	}
	_, sigPrefix, err := receiptDomainPrefixes(r.SchemaVersion)
	if err != nil {
		return err
	}
	preimage := make([]byte, 0, len(sigPrefix)+len(core))
	preimage = append(preimage, sigPrefix...)
	preimage = append(preimage, core...)
	if !ed25519.Verify(matchedKey, preimage, sigBytes) {
		return fmt.Errorf("%w: ed25519 signature verification failed", ErrSignatureInvalid)
	}
	return nil
}

// LoadTrustedPublicKeys parses public key files or inline hex/versioned public
// keys while skipping empty entries and rejecting malformed non-empty key specs.
func LoadTrustedPublicKeys(sources ...string) ([]ed25519.PublicKey, error) {
	seen := make(map[string]struct{}, len(sources))
	out := make([]ed25519.PublicKey, 0, len(sources))
	for _, src := range sources {
		trimmed := strings.TrimSpace(src)
		if trimmed == "" {
			continue
		}
		var pub ed25519.PublicKey
		if inlinePub, err := signing.ParsePublicKey(trimmed); err == nil {
			pub = inlinePub
		} else {
			resolved := filepath.Clean(trimmed)
			if linfo, lerr := os.Lstat(resolved); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				ev, rerr := filepath.EvalSymlinks(resolved)
				if rerr != nil {
					return nil, fmt.Errorf("load trusted receipt public key %q: %w", trimmed, rerr)
				}
				resolved = ev
			}
			raw, rerr := securefile.Read(resolved, securefile.Options{
				MaxBytes:      64 * 1024,
				RejectSymlink: true,
			})
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) && !strings.ContainsAny(trimmed, "/\\") && !strings.HasPrefix(trimmed, ".") && filepath.Ext(trimmed) == "" {
					if _, pErr := signing.ParsePublicKey(trimmed); pErr != nil {
						return nil, fmt.Errorf("load trusted receipt public key %q: %w", trimmed, pErr)
					}
				}
				return nil, fmt.Errorf("load trusted receipt public key %q: %w", trimmed, rerr)
			}
			parsed, pErr := signing.ParsePublicKey(string(raw))
			if pErr != nil {
				return nil, fmt.Errorf("load trusted receipt public key %q: %w", trimmed, pErr)
			}
			pub = parsed
		}
		fp, err := signing.Fingerprint(pub)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[fp]; !dup {
			seen[fp] = struct{}{}
			out = append(out, pub)
		}
	}
	return out, nil
}
