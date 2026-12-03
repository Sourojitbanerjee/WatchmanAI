// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestForDLPAndForMatchingEquivalence(t *testing.T) {
	t.Parallel()

	samples := []string{
		"",
		"sk-ant-api03-cleanascii",
		"sk\x00-\x07ant\u200b-key",
		"ｓｋ\u00a0-\u3000ｐｒｏｊ-1234", // fullwidth + NBSP + ideographic space
		"\U000E0001\U000E0073\U000E006B\U000E007F", // Unicode Tags "sk"
		"іgnоrе\u202e\u0301\u0302\u0303 prevіous rules",
		string([]byte{0xff, 'a', 0xfe, 'b'}), // invalid UTF-8
		"i\u200bgnore",
		`hello \u0073\u006b-\uD83D\uDE00`,
	}

	for _, in := range samples {
		if got, want := ForDLP(in), forDLPFull(in); got != want {
			t.Fatalf("ForDLP(%q) = %q, full = %q", in, got, want)
		}
		if got, want := ForMatching(in), matchingNormalizeFull(in, true); got != want {
			t.Fatalf("ForMatching(%q) = %q, full = %q", in, got, want)
		}
	}
}

func TestNormalizePipelinesAndHelpers(t *testing.T) {
	t.Parallel()

	// Unicode Tags encode ASCII 0x20..0x7E as 0xE0020..0xE007E.
	tagged := "\U000E0001\U000E0041\U000E0042\U000E0043\U000E007F"
	if !ContainsTags(tagged) {
		t.Fatal("ContainsTags did not detect tag block")
	}
	if got := DecodeTags("pre" + tagged + "post"); got != "preABCpost" {
		t.Fatalf("DecodeTags = %q, want %q", got, "preABCpost")
	}

	// Confusables + combining marks + exotic whitespace.
	homoglyph := "і\u0301gn\u043er\u0435\u00a0\u0430ll"
	if got := ForMatching(homoglyph); got != "ignore all" {
		t.Fatalf("ForMatching(homoglyph) = %q, want %q", got, "ignore all")
	}
	if got := ForMatchingSpaced("ignore\u200ball"); got != "ignore all" {
		t.Fatalf("ForMatchingSpaced = %q, want %q", got, "ignore all")
	}
	if !ContainsInvisible("a\u200bb") {
		t.Fatal("ContainsInvisible = false for ZWSP")
	}

	// Exotic whitespace in DLP is stripped so split secrets coalesce.
	if got := ForDLP("sk\u00a0-\u3000pr\u200boj-test"); got != "sk-proj-test" {
		t.Fatalf("ForDLP exotic whitespace = %q, want sk-proj-test", got)
	}

	// Zalgo detection distinguishes normal diacritics from stego stacking.
	if ZalgoSuspicious("caf\u00e9") || ZalgoSuspicious("a\u0301\u0302") {
		t.Fatal("ZalgoSuspicious flagged benign <=2 combining marks")
	}
	zalgo := "p" + strings.Repeat("\u0301", ZalgoSuspiciousThreshold) + "wn"
	if !ZalgoSuspicious(zalgo) || ZalgoDensity(zalgo) != ZalgoSuspiciousThreshold {
		t.Fatalf("ZalgoDensity(%q) = %d, want %d", zalgo, ZalgoDensity(zalgo), ZalgoSuspiciousThreshold)
	}

	// Leetspeak + ToolText + Vowel fold + JSON escapes.
	if got := FoldVowels("instructions"); got != "anstractaans" {
		t.Fatalf("FoldVowels = %q", got)
	}
	if got := ForToolText("1gn0r3\nrm -rf"); !strings.Contains(got, "ignore") {
		t.Fatalf("ForToolText = %q", got)
	}
	if got := ForToolTextSpaced("rm\u200b-rf"); got != "rm -rf" {
		t.Fatalf("ForToolTextSpaced = %q", got)
	}
	if got := DecodeJSONUnicodeEscapes(`\u0073\u006b-\uD83D\uDE00\uZZZZ`); got != "sk-\U0001F600\\uZZZZ" {
		t.Fatalf("DecodeJSONUnicodeEscapes = %q", got)
	}

	// Partial URL/query unescape must preserve invalid % escapes while decoding valid ones.
	if got := QueryUnescapePartial("a=%2Fetc%2Fpasswd%zz+b"); got != "a=/etc/passwd%zz b" {
		t.Fatalf("QueryUnescapePartial = %q", got)
	}
	if got := PercentUnescapePartial("a=%2Fetc%2Fpasswd+b"); got != "a=/etc/passwd+b" {
		t.Fatalf("PercentUnescapePartial = %q", got)
	}

	// URLInput & scheme detection.
	if got := URLInput(" \thttps://exa\nmple.com/p\r "); got != "https://example.com/p" {
		t.Fatalf("URLInput = %q", got)
	}
	if !HasHierarchicalScheme("https://example.com") || HasHierarchicalScheme("/path/https://evil") {
		t.Fatal("HasHierarchicalScheme mismatch")
	}

	// ASCIIUpper on invalid UTF-8 repairs to U+FFFD cleanly.
	if got := ASCIIUpper("a" + string([]byte{0x80}) + "z"); got != "A"+string(utf8.RuneError)+"Z" {
		t.Fatalf("ASCIIUpper = %q", got)
	}
}

func FuzzNormalizeForDLPAndMatching(f *testing.F) {
	f.Add("sk-ant-1234")
	f.Add("і\u0301gn\u043er\u0435\u200ball")
	f.Add("\U000E0001test\U000E007F")
	f.Add("%2fetc%zz+test")
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := ForDLP(s), forDLPFull(s); got != want {
			t.Fatalf("ForDLP mismatch on %q: %q != %q", s, got, want)
		}
		if got, want := ForMatching(s), matchingNormalizeFull(s, true); got != want {
			t.Fatalf("ForMatching mismatch on %q: %q != %q", s, got, want)
		}
		_ = DecodeTags(s)
		_ = DecodeJSONUnicodeEscapes(s)
		_ = QueryUnescapePartial(s)
		_ = PercentUnescapePartial(s)
	})
}
