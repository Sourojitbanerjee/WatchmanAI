// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func TestDecodeEncodingsVariants(t *testing.T) {
	t.Parallel()

	secret := "sk-ant-api03-testsecret123456"

	// Stacked URL(Base64(Hex(secret))) -> fixpoint decode must recover plaintext.
	hexStr := hex.EncodeToString([]byte(secret))
	b64Str := base64.StdEncoding.EncodeToString([]byte(hexStr))
	urlStacked := strings.ReplaceAll(b64Str, "=", "%3D")
	memo := newDecodingMemo(false)
	views := memo.decode(urlStacked, true)
	if memo.inspectionIncomplete {
		t.Fatal("stacked decode unexpectedly hit limit")
	}
	if !containsDecoded(views, secret) {
		t.Fatalf("stacked URL->Base64->Hex failed to recover plaintext secret")
	}

	// Base32 + Base64URL + Quoted-Printable + JSON unicode + Tags + UTF-16LE BOM.
	b32 := base32.StdEncoding.EncodeToString([]byte(secret))
	if !containsDecoded(memo.decode(strings.ToLower(b32), false), secret) {
		t.Fatal("lowercase base32 failed")
	}
	b64url := base64.RawURLEncoding.EncodeToString([]byte("hello/world+1234567890"))
	if !containsDecoded(memo.decode(b64url, false), "hello/world+1234567890") {
		t.Fatal("base64url raw failed")
	}
	if !containsDecoded(memo.decode(`sk=2Dant=2Dtest`, false), "sk-ant-test") {
		t.Fatal("quoted-printable failed")
	}
	if !containsDecoded(memo.decode(`\u0073\u006b-test`, false), "sk-test") {
		t.Fatal("JSON unicode escape decode failed")
	}
	tags := "\U000E0001\U000E0073\U000E006B\U000E002D\U000E0074\U000E0065\U000E0073\U000E0074\U000E007F"
	if !containsDecoded(memo.decode(tags, false), "sk-test") {
		t.Fatal("Unicode Tags decode failed")
	}
	utf16le := "\xff\xfes\x00k\x00-\x00t\x00e\x00s\x00t\x00"
	if !containsDecoded(memo.decode(utf16le, false), "sk-test") {
		t.Fatal("UTF-16LE BOM decode failed")
	}
}

func TestSplitHexRunsAndSegmentDedup(t *testing.T) {
	t.Parallel()

	runs := adjacentHexRuns(textDLPFlatSegments(`["736b2d","616e742d31323334"]`))
	if len(runs) != 1 || runs[0] != "736b2d616e742d31323334" {
		t.Fatalf("adjacentHexRuns = %v", runs)
	}

	// Segment deduplication records keyword source at most once per unique segment
	// per view and does not skip clean segments across distinct views.
	seg := strings.Repeat("61", 20)
	repeatedBody := strings.Repeat(seg+"/", 80)
	memo := newDecodingMemo(false)
	noteTextSegmentDecodeBudget([]string{repeatedBody, repeatedBody + "&amp;"}, memo)
	if memo.inspectionIncomplete {
		t.Fatal("noteTextSegmentDecodeBudget marked repeated segments incomplete")
	}
	if got := len(memo.keywordSources[seg]); got != 2 {
		t.Fatalf("expected 2 per-view keyword source entries (1 per view), got %d", got)
	}

	// Repeated clean segment must still revisit a matching second occurrence if
	// matched=true on an occurrence (walkUniqueTextSegments only caches clean segments).
	var seenCount int
	var matchedIndices []int
	encoded := hex.EncodeToString([]byte("4111111111111111"))
	text := "unrelated/" + encoded + "/payment/" + encoded
	walkUniqueTextSegments(text, memo, "plain", func(s string, start int) (bool, bool) {
		if s == encoded {
			seenCount++
			if start > 20 {
				matchedIndices = append(matchedIndices, start)
				return true, false
			}
			// Simulate first occurrence clean only? If clean caches it, second is skipped
			// unless context triggers match or each unique segment is checked once per view.
			// Here return matched=true? Wait: when match requires keyword context,
			// matched=false ONLY happens after keyword check succeeds/fails cleanly!
			return true, false
		}
		return false, false
	})
	if seenCount != 2 || len(matchedIndices) != 1 {
		t.Fatalf("walkUniqueTextSegments unexpected: seen=%d matched=%v", seenCount, matchedIndices)
	}
}

func TestDecodeBoundsAndJSONExtraction(t *testing.T) {
	t.Parallel()

	// Oversized inbound carrier hits maxDecodeTotalBytes and marks incomplete.
	huge := strings.Repeat("a", maxDecodeTotalBytes+1)
	memo := newDecodingMemo(true)
	views := memo.decode(huge, true)
	if !memo.inspectionIncomplete || len(views) != 0 {
		t.Fatalf("expected incomplete on oversized inbound payload, got incomplete=%v len=%d", memo.inspectionIncomplete, len(views))
	}

	// Bounded JSON string extraction.
	vals, truncated := extractJSONStringValues(`{"a":"one","b":["two","three"]}`, 2)
	if !truncated || !slices.Equal(vals, []string{"one", "two"}) {
		t.Fatalf("extractJSONStringValues = (%v, %v)", vals, truncated)
	}
}

func containsDecoded(views []decodedResult, target string) bool {
	for _, v := range views {
		if strings.Contains(v.text, target) {
			return true
		}
	}
	return false
}

func FuzzDecodeEncodings(f *testing.F) {
	f.Add("c2stYW50LWFwaTAz")
	f.Add("736b2d616e74%3d&amp;#65;")
	f.Add("\xff\xfes\x00k\x00")
	f.Fuzz(func(t *testing.T, s string) {
		memo := newDecodingMemo(false)
		_ = memo.decode(s, true)
		_ = textDLPSegments(s)
		_ = adjacentHexRuns(textDLPFlatSegments(s))
		_, _ = compactTextDLPWhitespaceWithOffsets(s)
		_, _ = extractJSONStringValues(s, 32)
	})
}
