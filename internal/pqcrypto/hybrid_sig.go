// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package pqcrypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// HybridSigSchema identifies Watchman's dual classical+post-quantum signature envelope.
	HybridSigSchema = "watchman.hybrid-sig/v1"
	hybridSigCtx    = "watchman-hybrid-ed25519-slhdsa-shake128f-v1"
)

// HybridSigPublicKey bundles both classical Ed25519 and post-quantum SLH-DSA-SHAKE-128f public keys.
type HybridSigPublicKey struct {
	Schema     string `json:"schema"`
	KeyID      string `json:"key_id"`
	Ed25519Pub string `json:"ed25519_pub_b64"`
	SLHDSAPub  string `json:"slhdsa_shake128f_pub_b64"`
}

// HybridSigPrivateKey bundles both Ed25519 and SLH-DSA-SHAKE-128f private keys.
type HybridSigPrivateKey struct {
	Schema      string `json:"schema"`
	KeyID       string `json:"key_id"`
	Ed25519Pub  string `json:"ed25519_pub_b64"`
	Ed25519Priv string `json:"ed25519_priv_b64"`
	SLHDSAPub   string `json:"slhdsa_shake128f_pub_b64"`
	SLHDSAPriv  string `json:"slhdsa_shake128f_priv_b64"`
}

// HybridSignature requires BOTH Ed25519 AND SLH-DSA-SHAKE-128f verification over
// a domain-separated SHA-256 || SHA3-256 dual digest.
type HybridSignature struct {
	Schema     string `json:"schema"`
	KeyID      string `json:"key_id"`
	Context    string `json:"context,omitempty"`
	SHA256     string `json:"sha256"`
	SHA3_256   string `json:"sha3_256"`
	Ed25519Sig string `json:"ed25519_sig_b64"`
	SLHDSASig  string `json:"slhdsa_shake128f_sig_b64"`
}

func hybridDualDigest(data []byte, contextLabel string) (d256 [32]byte, d3 [32]byte, combined []byte) {
	ctxBytes := []byte(strings.TrimSpace(contextLabel))
	h2 := sha256.New()
	_, _ = h2.Write([]byte(hybridSigCtx))
	_, _ = h2.Write([]byte{0})
	_, _ = h2.Write(ctxBytes)
	_, _ = h2.Write([]byte{0})
	_, _ = h2.Write(data)
	copy(d256[:], h2.Sum(nil))

	h3 := sha3.New256()
	_, _ = h3.Write([]byte(hybridSigCtx))
	_, _ = h3.Write([]byte{0})
	_, _ = h3.Write(ctxBytes)
	_, _ = h3.Write([]byte{0})
	_, _ = h3.Write(data)
	copy(d3[:], h3.Sum(nil))

	combined = make([]byte, 0, len(hybridSigCtx)+1+64)
	combined = append(combined, hybridSigCtx...)
	combined = append(combined, 0)
	combined = append(combined, d256[:]...)
	combined = append(combined, d3[:]...)
	return d256, d3, combined
}

// GenerateHybridSigKeyPair generates a dual Ed25519 + SLH-DSA-SHAKE-128f keypair.
func GenerateHybridSigKeyPair() (HybridSigPublicKey, HybridSigPrivateKey, error) {
	edPub, edPriv, err := ed25519.GenerateKey(randReader)
	if err != nil {
		return HybridSigPublicKey{}, HybridSigPrivateKey{}, err
	}
	pqPub, pqPriv, err := SLHDSAGenerateKey()
	if err != nil {
		ClearBytes(edPriv)
		return HybridSigPublicKey{}, HybridSigPrivateKey{}, err
	}
	defer ClearBytes(edPriv)
	defer ClearBytes(pqPriv)

	kidInput := make([]byte, 0, len(edPub)+len(pqPub))
	kidInput = append(kidInput, edPub...)
	kidInput = append(kidInput, pqPub...)
	kid := KeyFingerprint(kidInput)

	pub := HybridSigPublicKey{
		Schema:     HybridSigSchema,
		KeyID:      kid,
		Ed25519Pub: base64.StdEncoding.EncodeToString(edPub),
		SLHDSAPub:  base64.StdEncoding.EncodeToString(pqPub),
	}
	priv := HybridSigPrivateKey{
		Schema:      HybridSigSchema,
		KeyID:       kid,
		Ed25519Pub:  pub.Ed25519Pub,
		Ed25519Priv: base64.StdEncoding.EncodeToString(edPriv),
		SLHDSAPub:   pub.SLHDSAPub,
		SLHDSAPriv:  base64.StdEncoding.EncodeToString(pqPriv),
	}
	return pub, priv, nil
}

// SignHybrid signs data using both Ed25519 and FIPS 205 SLH-DSA-SHAKE-128f over the dual digest.
func SignHybrid(priv HybridSigPrivateKey, data []byte, contextLabel string) (HybridSignature, error) {
	if priv.Schema != HybridSigSchema {
		return HybridSignature{}, fmt.Errorf("pqcrypto: unsupported hybrid key schema %q", priv.Schema)
	}
	edPriv, err := base64.StdEncoding.DecodeString(priv.Ed25519Priv)
	if err != nil || len(edPriv) != ed25519.PrivateKeySize {
		return HybridSignature{}, errors.New("pqcrypto: invalid Ed25519 private key")
	}
	defer ClearBytes(edPriv)

	pqPriv, err := base64.StdEncoding.DecodeString(priv.SLHDSAPriv)
	if err != nil || len(pqPriv) != SLHDSAPrivateKeySize {
		return HybridSignature{}, errors.New("pqcrypto: invalid SLH-DSA private key")
	}
	defer ClearBytes(pqPriv)

	ctxLabel := strings.TrimSpace(contextLabel)
	d256, d3, combined := hybridDualDigest(data, ctxLabel)
	edSig := ed25519.Sign(edPriv, combined)
	pqSig, err := SLHDSASign(pqPriv, combined, []byte(ctxLabel), false)
	if err != nil {
		return HybridSignature{}, err
	}
	return HybridSignature{
		Schema:     HybridSigSchema,
		KeyID:      priv.KeyID,
		Context:    ctxLabel,
		SHA256:     hex.EncodeToString(d256[:]),
		SHA3_256:   hex.EncodeToString(d3[:]),
		Ed25519Sig: base64.StdEncoding.EncodeToString(edSig),
		SLHDSASig:  base64.StdEncoding.EncodeToString(pqSig),
	}, nil
}

// VerifyHybrid enforces strict AND verification: BOTH digests, Ed25519, AND
// SLH-DSA-SHAKE-128f must all succeed.
func VerifyHybrid(pub HybridSigPublicKey, data []byte, sig HybridSignature) error {
	if pub.Schema != HybridSigSchema || sig.Schema != HybridSigSchema {
		return errors.New("pqcrypto: unsupported hybrid signature schema")
	}
	if pub.KeyID != "" && sig.KeyID != "" && pub.KeyID != sig.KeyID {
		return errors.New("pqcrypto: hybrid key_id mismatch")
	}
	edPub, err := base64.StdEncoding.DecodeString(pub.Ed25519Pub)
	if err != nil || len(edPub) != ed25519.PublicKeySize {
		return errors.New("pqcrypto: invalid Ed25519 public key")
	}
	pqPub, err := base64.StdEncoding.DecodeString(pub.SLHDSAPub)
	if err != nil || len(pqPub) != SLHDSAPublicKeySize {
		return errors.New("pqcrypto: invalid SLH-DSA public key")
	}
	edSig, err := base64.StdEncoding.DecodeString(sig.Ed25519Sig)
	if err != nil || len(edSig) != ed25519.SignatureSize {
		return errors.New("pqcrypto: malformed Ed25519 signature")
	}
	pqSig, err := base64.StdEncoding.DecodeString(sig.SLHDSASig)
	if err != nil || len(pqSig) != SLHDSASignatureSize {
		return errors.New("pqcrypto: malformed SLH-DSA signature")
	}
	ctxLabel := strings.TrimSpace(sig.Context)
	d256, d3, combined := hybridDualDigest(data, ctxLabel)
	if sig.SHA256 != hex.EncodeToString(d256[:]) || sig.SHA3_256 != hex.EncodeToString(d3[:]) {
		return errors.New("pqcrypto: dual digest mismatch")
	}
	if !ed25519.Verify(edPub, combined, edSig) {
		return errors.New("pqcrypto: classical Ed25519 signature invalid")
	}
	if !SLHDSAVerify(pqPub, combined, []byte(ctxLabel), pqSig) {
		return errors.New("pqcrypto: post-quantum SLH-DSA-SHAKE-128f signature invalid")
	}
	return nil
}
