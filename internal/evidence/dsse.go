// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// InTotoStatementType is the standard in-toto v1 statement URI.
	InTotoStatementType = "https://in-toto.io/Statement/v1"
	// InTotoPayloadType is the standard DSSE media type for in-toto statements.
	InTotoPayloadType = "application/vnd.in-toto+json"
	// WatchmanReceiptPredicateType identifies Watchman v2 action receipts inside in-toto.
	WatchmanReceiptPredicateType = "https://watchman.dev/schemas/action-receipt/v2"
)

// DSSEEnvelope is a Dead Simple Signing Envelope v1 carrying base64-encoded
// canonical bytes and Ed25519 signatures bound via standard PAE pre-authentication.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// DSSESignature binds a SHA-256 public-key fingerprint keyid to a base64 Ed25519 sig.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// InTotoStatement wraps a Watchman receipt in an industry-standard in-toto v1 statement.
type InTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []InTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     receipt.Receipt `json:"predicate"`
}

// InTotoSubject pins the receipt identity and canonical SHA-256 digest.
type InTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// DSSEPAE computes the standard DSSE v1 Pre-Authentication Encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload.
func DSSEPAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteByte(' ')
	buf.WriteString(payloadType)
	buf.WriteByte(' ')
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteByte(' ')
	buf.Write(payload)
	return buf.Bytes()
}

// WrapReceiptDSSE converts a Watchman receipt into an RFC 8785 JCS-canonicalized
// in-toto Statement v1 wrapped inside a signed DSSE v1 envelope.
func WrapReceiptDSSE(r receipt.Receipt, priv ed25519.PrivateKey) (DSSEEnvelope, error) {
	if err := r.ValidateStructure(); err != nil {
		return DSSEEnvelope{}, fmt.Errorf("dsse: invalid receipt: %w", err)
	}
	if err := signing.ValidatePrivateKeyConsistency(priv); err != nil {
		return DSSEEnvelope{}, fmt.Errorf("dsse: invalid signing key: %w", err)
	}
	digestHex := strings.TrimPrefix(r.ReceiptHash, "sha256:")
	if len(digestHex) != 64 {
		rawHash := sha256.Sum256([]byte(r.ReceiptHash))
		digestHex = hex.EncodeToString(rawHash[:])
	}
	stmt := InTotoStatement{
		Type: InTotoStatementType,
		Subject: []InTotoSubject{{
			Name:   "watchman:receipt:" + r.ReceiptID,
			Digest: map[string]string{"sha256": digestHex},
		}},
		PredicateType: WatchmanReceiptPredicateType,
		Predicate:     r,
	}
	rawStmt, err := json.Marshal(stmt)
	if err != nil {
		return DSSEEnvelope{}, err
	}
	canonicalPayload, err := CanonicalizeJCS(rawStmt)
	if err != nil {
		return DSSEEnvelope{}, err
	}

	pae := DSSEPAE(InTotoPayloadType, canonicalPayload)
	sig := ed25519.Sign(priv, pae)
	pub := priv.Public().(ed25519.PublicKey)
	fp, err := signing.Fingerprint(pub)
	if err != nil {
		return DSSEEnvelope{}, fmt.Errorf("dsse: compute key fingerprint: %w", err)
	}

	return DSSEEnvelope{
		PayloadType: InTotoPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(canonicalPayload),
		Signatures: []DSSESignature{{
			KeyID: fp,
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}, nil
}

// VerifyDSSEEnvelope strictly verifies a DSSE v1 envelope signature against
// trustedKeys, validates that payload bytes match RFC 8785 JCS canonical form,
// decodes the in-toto v1 statement, and validates the embedded Watchman receipt.
func VerifyDSSEEnvelope(env DSSEEnvelope, trustedKeys []ed25519.PublicKey) (InTotoStatement, string, error) {
	if env.PayloadType != InTotoPayloadType {
		return InTotoStatement{}, "", fmt.Errorf("dsse: unsupported payloadType %q", env.PayloadType)
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > 4 {
		return InTotoStatement{}, "", fmt.Errorf("dsse: expected 1..4 signatures, got %d", len(env.Signatures))
	}
	if len(trustedKeys) == 0 {
		return InTotoStatement{}, "", errors.New("dsse: at least one trusted public key is required")
	}

	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return InTotoStatement{}, "", fmt.Errorf("dsse: invalid base64 payload: %w", err)
	}
	jcsCheck, err := CanonicalizeJCS(payloadBytes)
	if err != nil || !bytes.Equal(payloadBytes, jcsCheck) {
		return InTotoStatement{}, "", errors.New("dsse: payload is not canonical RFC 8785 JCS JSON")
	}

	keyMap := make(map[string]ed25519.PublicKey, len(trustedKeys))
	for _, pub := range trustedKeys {
		if len(pub) == ed25519.PublicKeySize {
			if fp, ferr := signing.Fingerprint(pub); ferr == nil {
				keyMap[fp] = pub
			}
		}
	}

	pae := DSSEPAE(env.PayloadType, payloadBytes)
	verifiedKeyID := ""
	for _, entry := range env.Signatures {
		pub, ok := keyMap[entry.KeyID]
		if !ok {
			continue
		}
		sig, derr := base64.StdEncoding.DecodeString(entry.Sig)
		if derr != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sig) {
			verifiedKeyID = entry.KeyID
			break
		}
	}
	if verifiedKeyID == "" {
		return InTotoStatement{}, "", errors.New("dsse: no signature verified under trusted public keys")
	}

	var stmt InTotoStatement
	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stmt); err != nil {
		return InTotoStatement{}, "", fmt.Errorf("dsse: decode in-toto statement: %w", err)
	}
	if stmt.Type != InTotoStatementType {
		return InTotoStatement{}, "", fmt.Errorf("dsse: unexpected statement _type %q", stmt.Type)
	}
	if stmt.PredicateType != WatchmanReceiptPredicateType {
		return InTotoStatement{}, "", fmt.Errorf("dsse: unexpected predicateType %q", stmt.PredicateType)
	}
	if err := stmt.Predicate.ValidateStructure(); err != nil {
		return InTotoStatement{}, "", fmt.Errorf("dsse: invalid predicate receipt: %w", err)
	}
	wantHex := strings.TrimPrefix(stmt.Predicate.ReceiptHash, "sha256:")
	if len(stmt.Subject) == 0 || stmt.Subject[0].Digest["sha256"] != wantHex {
		return InTotoStatement{}, "", errors.New("dsse: subject digest does not match predicate receipt_hash")
	}
	return stmt, verifiedKeyID, nil
}
