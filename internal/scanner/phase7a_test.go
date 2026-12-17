// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestContentEntropyStructuredAndFalsePositiveGuards(t *testing.T) {
	t.Parallel()

	secret := "Zq7Lm2Xp9Rt4Vw8Yb1Nc6Hk3Df5Gs0Jd"
	hits := ScanContentEntropy(`{"secret":"`+secret+`"}`, 32, 4.5)
	if len(hits) != 1 || hits[0].Length != len(secret) {
		t.Fatalf("expected one isolated entropy hit for JSON value, got %+v", hits)
	}
	if hits[0].Position < 0 || hits[0].Position+hits[0].Length > len(`{"secret":"`+secret+`"}`) {
		t.Fatalf("hit position out of range: %+v", hits)
	}

	clean := strings.Join([]string{
		`{"uuid":"123e4567-e89b-12d3-a456-426614174000"}`,
		`sha256=` + strings.Repeat("a", 64),
		`This is a long ordinary documentation sentence with no secret values.`,
		`{"path":"/api/v1/projects/42/issues?state=open"}`,
	}, "\n")
	if got := ScanContentEntropy(clean, 24, 3.5); len(got) != 0 {
		t.Fatalf("unexpected entropy hits on UUID/digest/prose: %+v", got)
	}
}

func TestCryptoAddressChecksumValidators(t *testing.T) {
	t.Parallel()

	if !validateBech32Address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") {
		t.Fatal("expected valid BIP-173 Bech32 address")
	}
	if validateBech32Address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5") {
		t.Fatal("mutated Bech32 checksum must be rejected")
	}
	if validateBech32Address("notanaddress1qqqqqqqqqqqqqqqqqqqqqqqqq") {
		t.Fatal("unknown HRP must be rejected")
	}
	if !validateBase58Address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2") {
		t.Fatal("expected valid Bitcoin Base58Check address")
	}
	if validateBase58Address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3") {
		t.Fatal("mutated Base58Check checksum must be rejected")
	}

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.ResponseScanning.Enabled = false
	sc := MustNew(cfg)
	defer sc.Close()
	res := sc.ScanTextForDLP(context.Background(), "wallet bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 and 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
	names := matchPatternNames(res.Matches)
	hasBech, hasBase := false, false
	for _, n := range names {
		if n == "Bitcoin Bech32 Address" {
			hasBech = true
		}
		if n == "Bitcoin Base58 Address" {
			hasBase = true
		}
	}
	if !hasBech || !hasBase {
		t.Fatalf("expected both Bitcoin address patterns, got %v", names)
	}
	if res := sc.ScanTextForDLP(context.Background(), "wallet bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"); !res.Clean {
		t.Fatalf("invalid checksum address must not match: %v", matchPatternNames(res.Matches))
	}
}

func TestAdjacentJSONFragmentSecretDetection(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	defer sc.Close()

	parts := []string{"ghp_" + strings.Repeat("A", 10), strings.Repeat("B", 26)}
	payload := `{"args":["` + parts[0] + `","` + parts[1] + `"]}`
	if strings.Contains(payload, parts[0]+parts[1]) {
		t.Fatal("test fixture must not contain the contiguous token")
	}
	res := sc.ScanTextForDLP(context.Background(), payload)
	if res.Clean {
		t.Fatal("expected split JSON-string GitHub token to be detected")
	}
	found := false
	for _, m := range res.Matches {
		if m.PatternName == "GitHub Token" && strings.Contains(m.ViewLabel, "json_fragment_join") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected json_fragment_join detection, got %+v", res.Matches)
	}
}

func TestDecodeDepthAndOversizedInputBounds(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	defer sc.Close()

	// Deeply nested/encoded payload must stay bounded and complete.
	payload := `ghp_` + strings.Repeat("Z", 36)
	for range 8 {
		payload = base64Std(payload)
	}
	res := sc.ScanTextForDLP(context.Background(), payload)
	if res.Clean {
		t.Fatal("expected multi-layer encoded secret detection")
	}

	// Oversized input is rejected explicitly by content entropy, never silently clean.
	big := strings.Repeat("x", MaxContentEntropyInput+1)
	if hits := ScanContentEntropy(big, 32, 4.5); len(hits) != 0 {
		t.Fatalf("oversized content entropy input must be rejected, got %d hits", len(hits))
	}
}

func TestEthereumEIP55AndSolanaValidators(t *testing.T) {
	t.Parallel()

	if got := keccak256(nil); got[0] != 0xc5 || got[31] != 0x70 {
		t.Fatalf("keccak256(empty) mismatch: %x", got)
	}
	if got := keccak256([]byte("abc")); got[0] != 0x4e || got[1] != 0x03 || got[2] != 0x65 || got[31] != 0x45 {
		t.Fatalf("keccak256(abc) mismatch: %x", got)
	}

	validETH := []string{
		"0x52908400098527886E0F7030069857D2E4169EE7",
		"0x8617E340B3D01FA5F11F306F4090FD50E238070D",
		"0xde709f2102306220921060314715629080e2fb77",
		"0x27b1fdb04752bbc536007a920d24acb045561c26",
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	}
	for _, addr := range validETH {
		if !validateEthereumAddress(addr) {
			t.Fatalf("expected valid EIP-55 address %s", addr)
		}
	}
	invalidETH := []string{
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", // mixed case checksum mismatch
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe",
		"0xGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG",
		"5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
	}
	for _, addr := range invalidETH {
		if validateEthereumAddress(addr) {
			t.Fatalf("expected invalid Ethereum address rejected: %s", addr)
		}
	}

	validSolana := []string{
		"So11111111111111111111111111111111111111112",
		"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
	}
	for _, addr := range validSolana {
		if !validateSolanaAddress(addr) {
			t.Fatalf("expected valid 32-byte Base58 Solana address %s", addr)
		}
	}
	invalidSolana := []string{
		strings.Repeat("z", 44),           // decodes to 33 bytes
		"1111111111111111111111111111111", // 31 bytes
		"0OIl",
		"not-a-solana-address",
	}
	for _, addr := range invalidSolana {
		if validateSolanaAddress(addr) {
			t.Fatalf("expected invalid Solana address rejected: %s", addr)
		}
	}

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.ResponseScanning.Enabled = false
	sc := MustNew(cfg)
	defer sc.Close()
	res := sc.ScanTextForDLP(t.Context(), "eth wallet 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed solana wallet So11111111111111111111111111111111111111112")
	names := matchPatternNames(res.Matches)
	hasETH, hasSOL := false, false
	for _, n := range names {
		if n == "Ethereum Address" {
			hasETH = true
		}
		if n == "Solana Address" {
			hasSOL = true
		}
	}
	if !hasETH || !hasSOL {
		t.Fatalf("expected Ethereum and contextual Solana matches, got %v", names)
	}
	if res := sc.ScanTextForDLP(t.Context(), "invalid mixed eth 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"); !res.Clean {
		t.Fatalf("invalid EIP-55 checksum must not match: %v", matchPatternNames(res.Matches))
	}
	if res := sc.ScanTextForDLP(t.Context(), "bare key So11111111111111111111111111111111111111112"); !res.Clean {
		t.Fatalf("Solana address without context keyword must not match: %v", matchPatternNames(res.Matches))
	}
}
