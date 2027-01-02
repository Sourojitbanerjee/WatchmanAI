// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package mediation implements Watchman's compact per-request mediation
// envelope (RFC 8941 Structured-Fields Dictionary) carried on outbound HTTP
// requests (Watchman-Mediation) and MCP messages (_meta["ai.watchman/mediation"]),
// with optional Ed25519 signing and offline verification.
package mediation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// HeaderName is the HTTP header carrying the RFC 8941 mediation envelope.
	HeaderName = "Watchman-Mediation"
	// MCPMetaKey is the MCP JSON-RPC _meta key carrying the mediation envelope.
	MCPMetaKey = "ai.watchman/mediation"
	// EnvelopeVersion is the current wire schema version.
	EnvelopeVersion = 1
	sigDomainPrefix = "watchman-mediation-v1\x00"
)

// Envelope captures bounded, non-secret attestation metadata for one mediated request.
type Envelope struct {
	Version    int    `json:"v"`
	Action     string `json:"act"`
	Verdict    string `json:"vd"`
	Actor      string `json:"actor,omitempty"`
	PolicyHash string `json:"ph"` // base64 of first 16 bytes of SHA-256 policy hash (or raw hex truncated)
	ReceiptID  string `json:"rid,omitempty"`
	Timestamp  int64  `json:"ts"`
	Hop        int    `json:"hop,omitempty"`
	KeyID      string `json:"kid,omitempty"`
	Signature  string `json:"sig,omitempty"`
}

// New constructs a normalized Envelope from Watchman runtime fields.
func New(action, verdict, actor, policyHashHex, receiptID string, hop int, now time.Time) Envelope {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return Envelope{
		Version:    EnvelopeVersion,
		Action:     safeToken(action, "request"),
		Verdict:    safeToken(verdict, "allow"),
		Actor:      safeString(actor),
		PolicyHash: truncatePolicyDigest(policyHashHex),
		ReceiptID:  safeString(receiptID),
		Timestamp:  now.Unix(),
		Hop:        max(0, hop),
	}
}

// CanonicalString returns the deterministic RFC 8941 dictionary string without signature fields.
func (e Envelope) CanonicalString() string {
	parts := []string{
		fmt.Sprintf("v=%d", e.Version),
		fmt.Sprintf("act=%q", safeToken(e.Action, "request")),
		fmt.Sprintf("vd=%q", safeToken(e.Verdict, "allow")),
	}
	if e.Actor != "" {
		parts = append(parts, fmt.Sprintf("actor=%q", safeString(e.Actor)))
	}
	parts = append(parts, fmt.Sprintf("ph=:%s:", e.PolicyHash))
	if e.ReceiptID != "" {
		parts = append(parts, fmt.Sprintf("rid=%q", safeString(e.ReceiptID)))
	}
	parts = append(parts, fmt.Sprintf("ts=%d", e.Timestamp))
	if e.Hop > 0 {
		parts = append(parts, fmt.Sprintf("hop=%d", e.Hop))
	}
	return strings.Join(parts, ", ")
}

// Sign attaches an Ed25519 signature and key fingerprint to e.
func (e *Envelope) Sign(priv ed25519.PrivateKey) error {
	if e == nil {
		return errors.New("mediation: nil envelope")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("mediation: invalid Ed25519 private key")
	}
	if e.Version == 0 {
		e.Version = EnvelopeVersion
	}
	pub := priv.Public().(ed25519.PublicKey)
	fp, err := signing.Fingerprint(pub)
	if err != nil {
		return err
	}
	msg := append([]byte(sigDomainPrefix), []byte(e.CanonicalString())...)
	sig := ed25519.Sign(priv, msg)
	e.KeyID = fp
	e.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// FormatHeader encodes e as an RFC 8941 Structured-Fields Dictionary string.
func (e Envelope) FormatHeader() string {
	base := e.CanonicalString()
	if e.Signature == "" {
		return base
	}
	if e.KeyID != "" {
		return fmt.Sprintf("%s, kid=%q, sig=:%s:", base, safeString(e.KeyID), e.Signature)
	}
	return fmt.Sprintf("%s, sig=:%s:", base, e.Signature)
}

// ToMCPMeta returns a JSON-safe map suitable for _meta["ai.watchman/mediation"].
func (e Envelope) ToMCPMeta() map[string]any {
	m := map[string]any{
		"v":   e.Version,
		"act": safeToken(e.Action, "request"),
		"vd":  safeToken(e.Verdict, "allow"),
		"ph":  e.PolicyHash,
		"ts":  e.Timestamp,
	}
	if e.Actor != "" {
		m["actor"] = safeString(e.Actor)
	}
	if e.ReceiptID != "" {
		m["rid"] = safeString(e.ReceiptID)
	}
	if e.Hop > 0 {
		m["hop"] = e.Hop
	}
	if e.KeyID != "" {
		m["kid"] = safeString(e.KeyID)
	}
	if e.Signature != "" {
		m["sig"] = e.Signature
	}
	return m
}

// ParseHeader decodes an RFC 8941 Watchman-Mediation dictionary header strictly.
func ParseHeader(raw string) (Envelope, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Envelope{}, errors.New("mediation: empty header")
	}
	var e Envelope
	seen := make(map[string]bool)
	for _, entry := range strings.Split(trimmed, ",") {
		part := strings.TrimSpace(entry)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return Envelope{}, fmt.Errorf("mediation: malformed dictionary member %q", part)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if seen[k] {
			return Envelope{}, fmt.Errorf("mediation: duplicate key %q", k)
		}
		seen[k] = true
		switch k {
		case "v":
			n, err := strconv.Atoi(v)
			if err != nil {
				return Envelope{}, fmt.Errorf("mediation: invalid version %q", v)
			}
			e.Version = n
		case "ts":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return Envelope{}, fmt.Errorf("mediation: invalid timestamp %q", v)
			}
			e.Timestamp = n
		case "hop":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return Envelope{}, fmt.Errorf("mediation: invalid hop %q", v)
			}
			e.Hop = n
		case "act":
			s, err := unquoteSFString(v)
			if err != nil {
				return Envelope{}, err
			}
			e.Action = s
		case "vd":
			s, err := unquoteSFString(v)
			if err != nil {
				return Envelope{}, err
			}
			e.Verdict = s
		case "actor":
			s, err := unquoteSFString(v)
			if err != nil {
				return Envelope{}, err
			}
			e.Actor = s
		case "rid":
			s, err := unquoteSFString(v)
			if err != nil {
				return Envelope{}, err
			}
			e.ReceiptID = s
		case "kid":
			s, err := unquoteSFString(v)
			if err != nil {
				return Envelope{}, err
			}
			e.KeyID = s
		case "ph":
			s, err := unquoteSFBytes(v)
			if err != nil {
				return Envelope{}, err
			}
			e.PolicyHash = s
		case "sig":
			s, err := unquoteSFBytes(v)
			if err != nil {
				return Envelope{}, err
			}
			e.Signature = s
		default:
			return Envelope{}, fmt.Errorf("mediation: unknown key %q", k)
		}
	}
	if e.Version != EnvelopeVersion {
		return Envelope{}, fmt.Errorf("mediation: unsupported version %d", e.Version)
	}
	if e.PolicyHash == "" || e.Action == "" || e.Verdict == "" || e.Timestamp == 0 {
		return Envelope{}, errors.New("mediation: missing required fields (v, act, vd, ph, ts)")
	}
	return e, nil
}

// Verify checks the Ed25519 signature over e's canonical RFC 8941 dictionary bytes.
func (e Envelope) Verify(trusted []ed25519.PublicKey) (string, error) {
	if e.Version != EnvelopeVersion {
		return "", fmt.Errorf("mediation: unsupported version %d", e.Version)
	}
	if strings.TrimSpace(e.Signature) == "" {
		return "", errors.New("mediation: unsigned envelope")
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("mediation: malformed Ed25519 signature")
	}
	if len(trusted) == 0 {
		return "", errors.New("mediation: no trusted public keys supplied")
	}
	msg := append([]byte(sigDomainPrefix), []byte(e.CanonicalString())...)
	for _, pub := range trusted {
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(pub, msg, sig) {
			fp, err := signing.Fingerprint(pub)
			if err != nil {
				return "", err
			}
			if e.KeyID != "" && e.KeyID != fp {
				continue
			}
			return fp, nil
		}
	}
	return "", errors.New("mediation: signature verification failed against trusted keys")
}

// KnownKeys returns sorted canonical dictionary key names.
func KnownKeys() []string {
	keys := []string{"v", "act", "vd", "actor", "ph", "rid", "ts", "hop", "kid", "sig"}
	sort.Strings(keys)
	return keys
}

func truncatePolicyDigest(policyHash string) string {
	trimmed := strings.TrimSpace(policyHash)
	if trimmed == "" {
		sum := sha256.Sum256([]byte("defaults"))
		return base64.StdEncoding.EncodeToString(sum[:16])
	}
	sum := sha256.Sum256([]byte(trimmed))
	return base64.StdEncoding.EncodeToString(sum[:16])
}

func safeToken(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 32; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '/' || c == ':' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func safeString(raw string) string {
	s := strings.TrimSpace(raw)
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 96; i++ {
		c := s[i]
		if c >= 0x20 && c < 0x7f && c != '"' && c != '\\' && c != ',' && c != ';' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unquoteSFString(v string) (string, error) {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return "", fmt.Errorf("mediation: expected quoted string, got %q", v)
	}
	inner := v[1 : len(v)-1]
	if strings.ContainsAny(inner, "\"\\") {
		return "", fmt.Errorf("mediation: invalid characters in string %q", v)
	}
	return inner, nil
}

func unquoteSFBytes(v string) (string, error) {
	if len(v) < 2 || v[0] != ':' || v[len(v)-1] != ':' {
		return "", fmt.Errorf("mediation: expected RFC 8941 byte sequence, got %q", v)
	}
	inner := v[1 : len(v)-1]
	if _, err := base64.StdEncoding.DecodeString(inner); err != nil {
		return "", fmt.Errorf("mediation: invalid base64 byte sequence: %w", err)
	}
	return inner, nil
}
