// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package seedprotect

import "testing"

func TestWordlistAndBIP39Detection(t *testing.T) {
	t.Parallel()

	if WordCount() != 2048 {
		t.Fatalf("WordCount() = %d, want 2048", WordCount())
	}

	// Standard valid 12-word BIP-39 test mnemonic ("abandon" x11 + "about").
	valid12 := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	matches := Detect("backup phrase: "+valid12+" end", 12, true)
	if len(matches) != 1 || matches[0].WordCount != 12 || !matches[0].ChecksumValid {
		t.Fatalf("Detect(valid12) = %+v", matches)
	}

	// Valid 24-word BIP-39 mnemonic ("abandon" x23 + "art").
	valid24 := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	matches24 := Detect(valid24, 12, true)
	if len(matches24) != 1 || matches24[0].WordCount != 24 || !matches24[0].ChecksumValid {
		t.Fatalf("Detect(valid24) = %+v", matches24)
	}

	// Bad checksum must be rejected when verifyChecksum=true, accepted when false.
	invalid12 := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	if got := Detect(invalid12, 12, true); len(got) != 0 {
		t.Fatalf("expected invalid checksum rejection, got %+v", got)
	}
	if got := Detect(invalid12, 12, false); len(got) != 1 || got[0].ChecksumValid {
		t.Fatalf("expected checksumValid=false when unchecked, got %+v", got)
	}

	// Unicode homoglyphs + zero-width characters inside seed words must still be caught.
	obfuscated := "ab\u200band\u043en abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	if got := Detect(obfuscated, 12, true); len(got) != 1 {
		t.Fatalf("expected obfuscated BIP-39 match, got %+v", got)
	}

	// Quote/JSON field boundaries must NOT merge across separate JSON fields.
	splitJSON := `{"a":"abandon abandon abandon abandon abandon abandon","b":"abandon abandon abandon abandon abandon about"}`
	if got := Detect(splitJSON, 12, false); len(got) != 0 {
		t.Fatalf("seed detector crossed JSON quote boundaries: %+v", got)
	}

	// Dots must NOT split words (field-join safety invariant).
	dotted := "abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.about"
	if got := Detect(dotted, 12, false); len(got) != 0 {
		t.Fatalf("seed detector unexpectedly split on '.': %+v", got)
	}
}

func FuzzDetectSeedPhrase(f *testing.F) {
	f.Add("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
	f.Add(`{"a":"abandon abandon abandon","b":"about"}`)
	f.Fuzz(func(t *testing.T, text string) {
		_ = Detect(text, 12, true)
		_ = Detect(text, 12, false)
	})
}
