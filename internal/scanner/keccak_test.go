// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"strings"
	"testing"
)

// TestKeccak256Vectors checks legacy Keccak-256 against authoritative vectors,
// including exact rate-block boundaries, boundary-plus-one inputs, multiple
// blocks, and inputs that need an extra padding block. Long vectors were
// generated with golang.org/x/crypto/sha3.NewLegacyKeccak256 during development
// only; runtime code has no external dependency.
func TestKeccak256Vectors(t *testing.T) {
	t.Parallel()

	vectors := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", nil, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{"abc", []byte("abc"), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
		{"quick_brown_fox", []byte("The quick brown fox jumps over the lazy dog"), "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"},
		{"rate_minus_1", []byte(strings.Repeat("a", 135)), "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"},
		{"rate_exact", []byte(strings.Repeat("a", 136)), "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"},
		{"rate_plus_1", []byte(strings.Repeat("a", 137)), "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39"},
		{"two_rates_minus_1", []byte(strings.Repeat("a", 271)), "132f47effd6c8b1b299efa53fe68aece77ec8ae4eb2e294f668eec94f76001e1"},
		{"two_rates_exact", []byte(strings.Repeat("a", 272)), "cf7fcd4f705ee749930d19ca84561a9bf62516bd90a471545fa2f49fdc7e63c8"},
		{"two_rates_plus_1", []byte(strings.Repeat("a", 273)), "5a7b8187d2778e614097fac3097573de1fee4d972304d3360796a857029bb176"},
		{"multi_block_1000", []byte(strings.Repeat("a", 1000)), "b6a4ac1f51884d71f30fa397a5e155de3099e11fc0edef5d08b646e621e19de9"},
		{"million_a", []byte(strings.Repeat("a", 1000000)), "fadae6b49f129bbb812be8407b7b2894f34aecf6dbd1f9b0f0c7e9853098fc96"},
	}
	for _, tc := range vectors {
		got := keccak256(tc.in)
		if gotHex := hex.EncodeToString(got[:]); gotHex != tc.want {
			t.Fatalf("%s: keccak256 mismatch\n got %s\nwant %s", tc.name, gotHex, tc.want)
		}
	}

	// Legacy Keccak-256 must NOT match FIPS-202 SHA3-256.
	got := keccak256([]byte("abc"))
	h := sha3.New256()
	_, _ = h.Write([]byte("abc"))
	if bytes.Equal(got[:], h.Sum(nil)) {
		t.Fatal("keccak256 matched SHA3-256; wrong padding")
	}
}

func FuzzKeccak256(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("abc"))
	f.Add(bytes.Repeat([]byte("a"), 135))
	f.Add(bytes.Repeat([]byte("a"), 136))
	f.Add(bytes.Repeat([]byte("a"), 137))
	f.Add(bytes.Repeat([]byte{0xff, 0x00, 0x7f}, 500))
	f.Fuzz(func(t *testing.T, data []byte) {
		a := keccak256(data)
		b := keccak256(data)
		if a != b {
			t.Fatalf("keccak256 is not deterministic for len=%d", len(data))
		}
	})
}
