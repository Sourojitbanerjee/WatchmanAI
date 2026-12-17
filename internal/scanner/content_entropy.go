// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxContentEntropyInput caps text inspected for high-entropy tokens.
	MaxContentEntropyInput = 8 * 1024 * 1024
	maxContentEntropyHits  = 32
)

// ContentEntropyHit describes one high-entropy token. The raw token is never
// logged; callers use Position/Length with finding.RedactValue.
type ContentEntropyHit struct {
	Position int
	Length   int
	Entropy  float64
}

var (
	uuidTokenRe      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexTokenRe       = regexp.MustCompile(`(?i)^[0-9a-f]{32,128}$`)
	digestContextRe  = regexp.MustCompile(`(?i)(sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|md5|blake2|digest|checksum|commit|integrity|hash)`)
	urlSchemeContext = regexp.MustCompile(`(?i)https?://|file://|data:|mailto:`)
)

// isEntropyDelimiter splits assignments, JSON punctuation and whitespace so a
// token inside {"secret":"..."} is isolated from its key and quotes.
func isEntropyDelimiter(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("=,:;\"'`{}[]()<>|\\/&?#", r)
}

// ScanContentEntropy finds high-entropy tokens in arbitrary structured or
// unstructured text using bounded, linear-time tokenization. It filters UUIDs,
// hex digests near digest keywords, URLs and prose-like words.
func ScanContentEntropy(text string, minLen int, threshold float64) []ContentEntropyHit {
	if text == "" || len(text) > MaxContentEntropyInput {
		return nil
	}
	if minLen <= 0 {
		minLen = 32
	}
	if threshold <= 0 || threshold > 8 {
		threshold = 4.5
	}
	var hits []ContentEntropyHit
	var tokenStart = -1
	flush := func(end int) bool {
		if tokenStart < 0 {
			return true
		}
		start := tokenStart
		tokenStart = -1
		tok := text[start:end]
		if len(tok) < minLen {
			return true
		}
		if !looksLikeHighEntropyToken(tok, text, start, end, threshold) {
			return true
		}
		hits = append(hits, ContentEntropyHit{Position: start, Length: end - start, Entropy: ShannonEntropy(tok)})
		return len(hits) < maxContentEntropyHits
	}
	for i, r := range text {
		if isEntropyDelimiter(r) {
			if !flush(i) {
				return hits
			}
			continue
		}
		if tokenStart < 0 {
			tokenStart = i
		}
	}
	flush(len(text))
	return hits
}

func looksLikeHighEntropyToken(tok, text string, start, end int, threshold float64) bool {
	if uuidTokenRe.MatchString(tok) {
		return false
	}
	// Ignore percent-encoded or punctuation-heavy prose fragments.
	printable := 0
	for _, r := range tok {
		if unicode.IsPrint(r) {
			printable++
		}
	}
	if printable == 0 {
		return false
	}
	// Require at least two character classes: upper, lower, digit.
	var upper, lower, digit bool
	for i := range len(tok) {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	classes := 0
	if upper {
		classes++
	}
	if lower {
		classes++
	}
	if digit {
		classes++
	}
	if classes < 2 {
		return false
	}
	// Mostly alphabetic words are prose, not secrets.
	letters := 0
	for i := range len(tok) {
		c := tok[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			letters++
		}
	}
	if letters*10 >= len(tok)*9 {
		return false
	}
	// Exclude hex digests when local context names a hash/digest.
	if hexTokenRe.MatchString(tok) {
		lo := max(0, start-48)
		hi := min(len(text), end+48)
		if digestContextRe.MatchString(text[lo:hi]) {
			return false
		}
	}
	if urlSchemeContext.MatchString(tok) {
		return false
	}
	return ShannonEntropy(tok) >= threshold
}

// EntropyCandidateToken reports whether a single token is suitable for
// hash-only taint tracking (length and character-class checks only).
func EntropyCandidateToken(tok string, minLen int) bool {
	if minLen <= 0 {
		minLen = 12
	}
	if len(tok) < minLen || len(tok) > 512 {
		return false
	}
	if !utf8.ValidString(tok) {
		return false
	}
	for _, r := range tok {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return ShannonEntropy(tok) >= 3.0
}
