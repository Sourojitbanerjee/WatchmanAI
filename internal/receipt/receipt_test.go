// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package receipt_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func TestReceiptBuildCanonicalSignVerifyAndAllVerdicts(t *testing.T) {
	t.Parallel()

	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := scanner.New(config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	verdicts := []decision.Verdict{
		decision.VerdictAllow,
		decision.VerdictWarn,
		decision.VerdictBlock,
		decision.VerdictRequireApproval,
		decision.VerdictContain,
		decision.VerdictKillSwitch,
	}

	prev := receipt.GenesisReceiptHash
	for _, v := range verdicts {
		rawSecret := "sk-ant-api03-verysecretvalue1234567890"
		in := receipt.BuildInput{
			Timestamp:          time.Date(2026, 12, 15, 1, 2, 3, 456000000, time.UTC),
			AgentID:            "agent-1",
			SessionID:          "Authorization: Bearer super_live_bearer_token_abc123",
			Transport:          "mcp_http",
			ActionCategory:     receipt.CategoryToolInvocation,
			RequestedOperation: "tools/call:http_get",
			Target:             "https://user:rawpass@api.example.com/data?token=secret999&safe=ok",
			ArgsDigest:         "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Verdict:            v,
			PolicyID:           "policy-hash-123",
			RuleID:             "dlp_secret",
			ReasonCode:         blockreason.DLPMatch,
			Reason:             "detected token " + rawSecret,
			Findings: []finding.Finding{{
				ID:               "f1",
				Scanner:          "dlp",
				RuleID:           "anthropic_key",
				Category:         finding.CategoryDLP,
				Severity:         "critical",
				Action:           "block",
				Location:         "params.arguments",
				Reason:           "credential match " + rawSecret,
				RedactedEvidence: rawSecret,
				Immutable:        true,
			}},
			PrevReceiptHash: prev,
			Scanner:         sc,
		}
		r, err := receipt.Build(t.Context(), in)
		if err != nil {
			t.Fatalf("Build(%s): %v", v, err)
		}
		if err := receipt.Sign(&r, priv); err != nil {
			t.Fatalf("Sign(%s): %v", v, err)
		}

		// Canonical bytes must be deterministic and secret-free.
		b1, err := r.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		b2, err := r.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("canonical encoding is non-deterministic")
		}
		serialized := string(b1)
		for _, leaked := range []string{"rawpass", "secret999", rawSecret, "super_live_bearer_token_abc123"} {
			if strings.Contains(serialized, leaked) {
				t.Fatalf("receipt leaked sensitive substring %q in %s", leaked, serialized)
			}
		}

		decoded, err := receipt.DecodeStrict(b1)
		if err != nil {
			t.Fatalf("DecodeStrict(%s): %v", v, err)
		}
		if err := receipt.VerifySignature(decoded, pub); err != nil {
			t.Fatalf("VerifySignature(%s): %v", v, err)
		}
		prev = decoded.ReceiptHash
	}
}

func TestReceiptCryptographicFailuresAndKeyRotation(t *testing.T) {
	t.Parallel()

	pub1, priv1, _ := signing.GenerateKeyPair()
	pub2, priv2, _ := signing.GenerateKeyPair()
	pubWrong, _, _ := signing.GenerateKeyPair()

	r, err := receipt.Build(t.Context(), receipt.BuildInput{
		AgentID:            "agent-rot",
		SessionID:          "sess_abcdef123456",
		Transport:          "fetch",
		RequestedOperation: "GET",
		Target:             "https://example.com/resource",
		Verdict:            decision.VerdictBlock,
		ReasonCode:         blockreason.SSRFMetadata,
		Reason:             "metadata blocked",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.Sign(&r, priv1); err != nil {
		t.Fatal(err)
	}

	// Wrong key -> ErrUntrustedKey.
	if err := receipt.VerifySignature(r, pubWrong); !errors.Is(err, receipt.ErrUntrustedKey) {
		t.Fatalf("expected ErrUntrustedKey, got %v", err)
	}

	// Key rotation: verifier trusts [pub1, pub2], works for both r (priv1) and r2 (priv2).
	if err := receipt.VerifySignature(r, pub2, pub1); err != nil {
		t.Fatalf("key rotation failed for old key: %v", err)
	}
	r2, _ := receipt.Build(t.Context(), receipt.BuildInput{
		AgentID:            "agent-rot",
		Transport:          "fetch",
		RequestedOperation: "GET",
		Target:             "https://example.com/next",
		Verdict:            decision.VerdictAllow,
		PrevReceiptHash:    r.ReceiptHash,
	})
	if err := receipt.Sign(&r2, priv2); err != nil {
		t.Fatal(err)
	}
	if err := receipt.VerifySignature(r2, pub1, pub2); err != nil {
		t.Fatalf("key rotation failed for new key: %v", err)
	}

	// Tampered verdict or reason -> ErrDigestMismatch / ErrSignatureInvalid.
	tampered := r
	tampered.Verdict = decision.VerdictAllow
	if err := receipt.VerifySignature(tampered, pub1); !errors.Is(err, receipt.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on modified receipt without rehash, got %v", err)
	}
	_ = tampered.Rehash()
	if err := receipt.VerifySignature(tampered, pub1); !errors.Is(err, receipt.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on modified receipt with recomputed hash, got %v", err)
	}

	// Corrupt signature -> ErrSignatureInvalid.
	badSig := r
	badSig.Signature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	if err := receipt.VerifySignature(badSig, pub1); !errors.Is(err, receipt.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid for invalid signature, got %v", err)
	}

	// Wrong signing key purpose file rejected.
	dir := t.TempDir()
	wrongPurposeKey := filepath.Join(dir, "wrong.key.json")
	if err := signing.SavePrivateKeyJSON(priv1, signing.PurposeRulesOfficialSigning, wrongPurposeKey); err != nil {
		t.Fatal(err)
	}
	if err := receipt.SignWithKeyFile(&r, wrongPurposeKey); !errors.Is(err, receipt.ErrWrongKeyPurpose) {
		t.Fatalf("expected ErrWrongKeyPurpose for rules key, got %v", err)
	}

	// Correct signing key purpose succeeds.
	rightPurposeKey := filepath.Join(dir, "receipt.key.json")
	if err := signing.SavePrivateKeyJSON(priv1, signing.PurposeReceiptSigning, rightPurposeKey); err != nil {
		t.Fatal(err)
	}
	if err := receipt.SignWithKeyFile(&r, rightPurposeKey); err != nil {
		t.Fatalf("SignWithKeyFile valid key: %v", err)
	}
	if err := receipt.VerifySignature(r, pub1); err != nil {
		t.Fatalf("VerifySignature after SignWithKeyFile: %v", err)
	}
}

func TestReceiptStrictDecodeRejectsSmugglingAndUnsupported(t *testing.T) {
	t.Parallel()

	_, priv, _ := signing.GenerateKeyPair()
	r, _ := receipt.Build(t.Context(), receipt.BuildInput{
		AgentID:            "agent-x",
		Transport:          "fetch",
		RequestedOperation: "GET",
		Target:             "https://api.example.com/ok",
		Verdict:            decision.VerdictAllow,
	})
	_ = receipt.Sign(&r, priv)
	raw, _ := r.CanonicalBytes()

	// Duplicate key injection.
	dupJSON := strings.Replace(string(raw), `"verdict":"ALLOW"`, `"verdict":"ALLOW","verdict":"BLOCK"`, 1)
	if _, err := receipt.DecodeStrict([]byte(dupJSON)); !errors.Is(err, receipt.ErrMalformedReceipt) {
		t.Fatalf("expected ErrMalformedReceipt for duplicate key, got %v", err)
	}

	// Case-folded field alias injection.
	aliasJSON := strings.Replace(string(raw), `"verdict":"ALLOW"`, `"Verdict":"ALLOW"`, 1)
	if _, err := receipt.DecodeStrict([]byte(aliasJSON)); !errors.Is(err, receipt.ErrMalformedReceipt) {
		t.Fatalf("expected ErrMalformedReceipt for case-folded key, got %v", err)
	}

	// Unknown field injection.
	unknownJSON := strings.TrimSuffix(string(raw), "}") + `,"extra":"evil"}`
	if _, err := receipt.DecodeStrict([]byte(unknownJSON)); !errors.Is(err, receipt.ErrMalformedReceipt) {
		t.Fatalf("expected ErrMalformedReceipt for unknown field, got %v", err)
	}

	// Unsupported schema version.
	v99 := strings.Replace(string(raw), `"schema_version":1`, `"schema_version":99`, 1)
	if _, err := receipt.DecodeStrict([]byte(v99)); !errors.Is(err, receipt.ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema, got %v", err)
	}

	// Unsupported signing algorithm.
	algSwap := strings.Replace(string(raw), `"signing_alg":"Ed25519"`, `"signing_alg":"RS256"`, 1)
	if _, err := receipt.DecodeStrict([]byte(algSwap)); !errors.Is(err, receipt.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm, got %v", err)
	}

	// Signing key purpose swap inside JSON must fail.
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["signing_key_purpose"] = "rules-official-signing"
	badPurposeBytes, _ := json.Marshal(m)
	if _, err := receipt.DecodeStrict(badPurposeBytes); !errors.Is(err, receipt.ErrWrongKeyPurpose) {
		t.Fatalf("expected ErrWrongKeyPurpose, got %v", err)
	}
}

func TestReceiptAuditHardening(t *testing.T) {
	t.Parallel()

	// 1. Multi-byte UTF-8 >1024 byte reason truncates on valid rune boundary without breaking round-trip.
	longUTF8 := strings.Repeat("🔒", 400) // 1600 bytes (> 1024 bytes, 4-byte runes)
	r, err := receipt.Build(t.Context(), receipt.BuildInput{
		Transport:          "mcp_stdio",
		RequestedOperation: "tools/call:test",
		Target:             "api.example.com/v1?token=supersecret&ok=1",
		Verdict:            decision.VerdictAllow,
		Reason:             longUTF8,
	})
	if err != nil {
		t.Fatalf("Build with long UTF-8 reason: %v", err)
	}
	if !utf8.ValidString(r.Reason) {
		t.Fatalf("truncated reason is invalid UTF-8")
	}
	if strings.Contains(r.Target, "supersecret") {
		t.Fatalf("scheme-less target query leaked secret: %q", r.Target)
	}
	raw, err := r.CanonicalBytes()
	if err != nil {
		t.Fatalf("CanonicalBytes: %v", err)
	}
	if _, err := receipt.DecodeStrict(raw); err != nil {
		t.Fatalf("DecodeStrict roundtrip on truncated UTF-8 failed: %v", err)
	}

	// 2. Non-canonical Base64 signature rejection.
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.Sign(&r, priv); err != nil {
		t.Fatal(err)
	}
	// Inject embedded newline which non-strict base64 ignores but Strict() rejects.
	nonCanon := r
	nonCanon.Signature = r.Signature[:10] + "\n" + r.Signature[10:]
	_ = nonCanon.Rehash()
	if err := receipt.VerifySignature(nonCanon, pub); err == nil {
		t.Fatalf("expected VerifySignature to reject non-canonical base64 newline in signature")
	}

	// 3. LoadTrustedPublicKeys accepts inline literal & rejects missing/huge/unparseable paths.
	inline := signing.EncodePublicKey(pub)
	loaded, err := receipt.LoadTrustedPublicKeys(inline)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("LoadTrustedPublicKeys inline: len=%d err=%v", len(loaded), err)
	}
	badPath := filepath.Join(t.TempDir(), "missing.pub")
	if _, err := receipt.LoadTrustedPublicKeys(badPath); err == nil {
		t.Fatalf("expected LoadTrustedPublicKeys to fail on missing pub file")
	}
}
