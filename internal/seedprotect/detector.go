// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package seedprotect

import (
	"crypto/sha256"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

var validLengths = []int{12, 15, 18, 21, 24}

// SeedMatch records a detected BIP-39 mnemonic sequence without storing secret words.
type SeedMatch struct {
	WordCount     int
	ChecksumValid bool
	Encoded       string
}

// SeedSpan records a SeedMatch along with its byte span in the scanned input.
type SeedSpan struct {
	SeedMatch
	Start int
	End   int
}

type tokenSpan struct {
	word    string
	start   int
	end     int
	segment int
}

// Detect scans text for BIP-39 seed phrases of at least minWords (12..24).
func Detect(text string, minWords int, verifyChecksum bool) []SeedMatch {
	spans := DetectSpans(text, minWords, verifyChecksum)
	if len(spans) == 0 {
		return nil
	}
	matches := make([]SeedMatch, 0, len(spans))
	for _, span := range spans {
		matches = append(matches, span.SeedMatch)
	}
	return matches
}

// DetectSpans scans text and returns byte-offset SeedSpans for redaction and reporting.
func DetectSpans(text string, minWords int, verifyChecksum bool) []SeedSpan {
	if !hasRawFields(text, max(minWords, validLengths[0])) {
		return nil
	}
	return detectSpansInTokens(tokenizeWithSpans(text), minWords, verifyChecksum)
}

func detectSpansInTokens(tokens []tokenSpan, minWords int, verifyChecksum bool) []SeedSpan {
	if len(tokens) < minWords {
		return nil
	}
	var matches []SeedSpan
	for _, wantLen := range validLengths {
		if wantLen < minWords {
			continue
		}
		if wantLen > len(tokens) {
			break
		}
		for start := 0; start <= len(tokens)-wantLen; start++ {
			if !IsWord(tokens[start].word) {
				continue
			}
			if tokens[start].segment != tokens[start+wantLen-1].segment {
				continue
			}
			if !allBIP39(tokens[start : start+wantLen]) {
				continue
			}
			checksumOK := validateChecksum(wordIndices(tokens[start : start+wantLen]))
			if verifyChecksum && !checksumOK {
				continue
			}
			matches = append(matches, SeedSpan{
				SeedMatch: SeedMatch{
					WordCount:     wantLen,
					ChecksumValid: checksumOK,
				},
				Start: tokens[start].start,
				End:   tokens[start+wantLen-1].end,
			})
			start += wantLen - 1
		}
	}
	return matches
}

func isSeedSeparator(r rune) bool {
	if unicode.IsSpace(r) || unicode.Is(unicode.Pd, r) || r == '\u180E' {
		return true
	}
	switch r {
	case ',', '_', '/', '|', ';', ':', '•', '·', '?', '#', '&', '=', '\\':
		return true
	default:
		return isSeedBoundary(r)
	}
}

var asciiSeedSeparator = func() (table [utf8.RuneSelf]bool) {
	for r := range rune(utf8.RuneSelf) {
		table[r] = isSeedSeparator(r)
	}
	return table
}()

func isSeedSeparatorFast(r rune) bool {
	if r >= 0 && r < utf8.RuneSelf {
		return asciiSeedSeparator[r]
	}
	return isSeedSeparator(r)
}

func isSeedBoundary(r rune) bool {
	switch r {
	case '"', '\'', '`', '<', '>', '＂', '＇', '｀':
		return true
	default:
		return unicode.In(r, unicode.Ps, unicode.Pe, unicode.Pi, unicode.Pf)
	}
}

func hasRawFields(text string, want int) bool {
	if want <= 0 {
		return true
	}
	fields := 0
	start := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if isSeedSeparatorFast(r) {
			if start < i {
				fields++
				if fields >= want {
					return true
				}
			}
			start = i + size
		}
		i += size
	}
	return start < len(text) && fields+1 >= want
}

func tokenizeWithSpans(text string) []tokenSpan {
	tokens := make([]tokenSpan, 0, 16)
	start := 0
	segment := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if isSeedSeparatorFast(r) {
			appendTokenSpan(&tokens, text, start, i, segment)
			start = i + size
			if isSeedBoundary(r) {
				segment++
			}
		}
		i += size
	}
	appendTokenSpan(&tokens, text, start, len(text), segment)
	return tokens
}

func appendTokenSpan(tokens *[]tokenSpan, text string, start, end, segment int) {
	if start >= end {
		return
	}
	word := strings.ToLower(normalize.ForDLP(strings.TrimSpace(text[start:end])))
	if word == "" {
		return
	}
	*tokens = append(*tokens, tokenSpan{
		word:    word,
		start:   start,
		end:     end,
		segment: segment,
	})
}

func allBIP39(words []tokenSpan) bool {
	for _, w := range words {
		if !IsWord(w.word) {
			return false
		}
	}
	return true
}

func wordIndices(words []tokenSpan) []int {
	indices := make([]int, len(words))
	for i, w := range words {
		indices[i] = IndexOf(w.word)
	}
	return indices
}

func validateChecksum(indices []int) bool {
	totalBits := len(indices) * 11
	checksumBits := totalBits / 33
	entropyBits := totalBits - checksumBits
	data := make([]byte, (totalBits+7)/8)
	for i, idx := range indices {
		for bit := 10; bit >= 0; bit-- {
			bitPos := i*11 + (10 - bit)
			if idx&(1<<bit) != 0 {
				data[bitPos/8] |= 1 << (7 - bitPos%8)
			}
		}
	}
	entropyBytes := data[:entropyBits/8]
	hash := sha256.Sum256(entropyBytes)
	for i := 0; i < checksumBits; i++ {
		dataBit := (data[(entropyBits+i)/8] >> (7 - (entropyBits+i)%8)) & 1
		hashBit := (hash[i/8] >> (7 - i%8)) & 1
		if dataBit != hashBit {
			return false
		}
	}
	return true
}
