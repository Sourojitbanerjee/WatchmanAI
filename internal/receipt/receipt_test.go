// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package receipt_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	v99 := strings.Replace(string(raw), fmt.Sprintf(`"schema_version":%d`, receipt.CurrentSchemaVersion), `"schema_version":99`, 1)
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

func TestReceiptSchemaV1CompatibilityUsesLegacyDomainPrefixes(t *testing.T) {
	t.Parallel()

	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	r, err := receipt.Build(t.Context(), receipt.BuildInput{
		Timestamp:          time.Date(2026, 12, 15, 1, 2, 3, 0, time.UTC),
		AgentID:            "legacy-agent",
		Transport:          "fetch",
		ActionCategory:     receipt.CategoryNetworkEgress,
		RequestedOperation: "GET",
		Target:             "https://example.com/legacy",
		Verdict:            decision.VerdictAllow,
		Outcome:            receipt.OutcomeAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Convert the built receipt to the original v1 schema shape: no v2 metadata.
	r.SchemaVersion = receipt.LegacySchemaVersion
	if err := r.Rehash(); err != nil {
		t.Fatal(err)
	}
	if err := receipt.Sign(&r, priv); err != nil {
		t.Fatal(err)
	}
	core, err := r.CanonicalCoreBytes()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(core, []byte("evidence_metadata")) {
		t.Fatalf("legacy v1 canonical core must not contain v2 metadata")
	}
	sum := sha256.Sum256(append([]byte("watchman-receipt-core-v1\x00"), core...))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if r.ReceiptHash != wantHash {
		t.Fatalf("legacy v1 hash = %s, want %s", r.ReceiptHash, wantHash)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(r.Signature)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append([]byte("watchman-receipt-sig-v1\x00"), core...)
	if !ed25519.Verify(pub, preimage, sig) {
		t.Fatalf("legacy v1 signature does not verify over v1 domain prefix")
	}
	raw, err := r.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := receipt.DecodeStrict(raw)
	if err != nil {
		t.Fatalf("decode legacy v1 receipt: %v", err)
	}
	if decoded.SchemaVersion != receipt.LegacySchemaVersion || decoded.EvidenceMetadata != nil {
		t.Fatalf("unexpected decoded legacy receipt: %+v", decoded)
	}
	if err := receipt.VerifySignature(decoded, pub); err != nil {
		t.Fatalf("verify legacy v1 receipt: %v", err)
	}
	// v2 receipts use distinct domain prefixes, so the v1 hash is not valid for v2.
	v2 := decoded
	v2.SchemaVersion = receipt.CurrentSchemaVersion
	if h, err := v2.ComputeHash(); err != nil || h == decoded.ReceiptHash {
		t.Fatalf("v2 hash must use v2 domain prefix and differ from v1: h=%s err=%v", h, err)
	}
}

func TestReceiptV2StructuredEvidenceMetadataIsSignedAndValidated(t *testing.T) {
	t.Parallel()

	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	base, err := receipt.Build(t.Context(), receipt.BuildInput{
		Transport:          "fetch",
		RequestedOperation: "GET",
		Target:             "https://example.com/one",
		Verdict:            decision.VerdictAllow,
	})
	if err != nil {
		t.Fatal(err)
	}
	meta := &receipt.EvidenceMetadata{
		Version:               receipt.EvidenceMetadataVersion,
		Finalization:          receipt.FinalizationRemoteDeliveryFailure,
		SupersedesReceiptID:   base.ReceiptID,
		SupersedesReceiptHash: base.ReceiptHash,
		DeliveryPolicy:        "fail_closed",
	}
	r, err := receipt.Build(t.Context(), receipt.BuildInput{
		Transport:          "fetch",
		RequestedOperation: "GET",
		Target:             "https://example.com/one",
		Verdict:            decision.VerdictAllow,
		Outcome:            receipt.OutcomeBlocked,
		ReasonCode:         blockreason.EvidenceFailure,
		Reason:             "remote delivery failed under fail_closed",
		EvidenceMetadata:   meta,
		PrevReceiptHash:    base.ReceiptHash,
	})
	if err != nil {
		t.Fatalf("build v2 metadata receipt: %v", err)
	}
	if err := receipt.Sign(&r, priv); err != nil {
		t.Fatalf("sign v2 metadata receipt: %v", err)
	}
	if r.SchemaVersion != receipt.CurrentSchemaVersion || r.EvidenceMetadata == nil {
		t.Fatalf("expected v2 receipt with metadata: %+v", r)
	}
	raw, err := r.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"evidence_metadata":{`)) {
		t.Fatalf("canonical bytes missing structured evidence metadata: %s", raw)
	}
	decoded, err := receipt.DecodeStrict(raw)
	if err != nil {
		t.Fatalf("decode v2 metadata receipt: %v", err)
	}
	if err := receipt.VerifySignature(decoded, pub); err != nil {
		t.Fatalf("verify v2 metadata receipt: %v", err)
	}

	// Tampering with metadata and recomputing the hash must invalidate signature.
	tampered := decoded
	cp := *decoded.EvidenceMetadata
	cp.SupersedesReceiptID = "rcp_tampered"
	tampered.EvidenceMetadata = &cp
	if err := tampered.Rehash(); err != nil {
		t.Fatal(err)
	}
	if err := receipt.VerifySignature(tampered, pub); !errors.Is(err, receipt.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid after metadata tamper, got %v", err)
	}

	// Legacy v1 schema cannot carry v2 structured metadata.
	legacy := r
	legacy.SchemaVersion = receipt.LegacySchemaVersion
	if err := legacy.Rehash(); err != nil {
		t.Fatal(err)
	}
	if err := legacy.ValidateStructure(); !errors.Is(err, receipt.ErrMalformedReceipt) {
		t.Fatalf("expected ErrMalformedReceipt for v1 with metadata, got %v", err)
	}

	// Unsupported metadata version and incomplete supersession link fail closed.
	badMeta := *meta
	badMeta.Version = 99
	bad, err := receipt.Build(t.Context(), receipt.BuildInput{
		Transport: "fetch", RequestedOperation: "GET", Verdict: decision.VerdictBlock,
		EvidenceMetadata: &badMeta,
	})
	if err == nil {
		t.Fatalf("expected unsupported metadata version to fail, got receipt %+v", bad)
	}
	missingLink := *meta
	missingLink.SupersedesReceiptHash = ""
	if _, err := receipt.Build(t.Context(), receipt.BuildInput{
		Transport: "fetch", RequestedOperation: "GET", Verdict: decision.VerdictBlock,
		EvidenceMetadata: &missingLink,
	}); !errors.Is(err, receipt.ErrMalformedReceipt) {
		t.Fatalf("expected ErrMalformedReceipt for missing supersession hash, got %v", err)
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
