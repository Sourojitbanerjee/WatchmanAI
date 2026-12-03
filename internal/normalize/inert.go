// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// inertRuneLimit bounds the precomputed normalization tables. One- and two-byte
// UTF-8 scalars sit below this limit, accelerating high-volume byte/decoded views.
const inertRuneLimit = 0x800

type segmentTable struct {
	inert  [inertRuneLimit / 64]uint64
	single [inertRuneLimit]string
}

type segmentTables struct {
	dlp      segmentTable
	matching [2]segmentTable
}

var segmentTablesOnce = sync.OnceValue(buildSegmentTables)

func buildSegmentTables() *segmentTables {
	t := &segmentTables{}
	for r := rune(0); r < inertRuneLimit; r++ {
		single := string(r)
		isolated := boundaryIsolated(r)
		t.dlp.fill(r, forDLPFull(single), isolated && !isDLPStripped(r))
		for i, recompose := range []bool{false, true} {
			t.matching[i].fill(r, matchingNormalizeFull(single, recompose), isolated && !isMatchingStripped(r))
		}
	}
	return t
}

func (t *segmentTable) fill(r rune, out string, eligible bool) {
	t.single[r] = out
	if eligible && out == string(r) {
		t.inert[r/64] |= uint64(1) << (r % 64)
	}
}

func boundaryIsolated(r rune) bool {
	if unicode.Is(unicode.Mn, r) {
		return false
	}
	if _, ok := confusableMap[r]; ok {
		return false
	}
	single := string(r)
	for _, form := range []norm.Form{norm.NFKC, norm.NFD, norm.NFC, norm.NFKD} {
		p := form.PropertiesString(single)
		if p.Size() != len(single) || p.CCC() != 0 || p.LeadCCC() != 0 || p.TrailCCC() != 0 ||
			len(p.Decomposition()) != 0 || !p.BoundaryBefore() || !p.BoundaryAfter() {
			return false
		}
		if !form.IsNormalString(single) {
			return false
		}
	}
	return true
}

func isMatchingStripped(r rune) bool {
	if r <= 0x1F && r != '\t' && r != '\n' && r != '\r' {
		return true
	}
	return r == 0x7F || (r >= 0x80 && r <= 0x9F) || unicode.Is(InvisibleRanges, r)
}

func isDLPStripped(r rune) bool {
	return isDLPControl(r) || isExoticWhitespace(r)
}

func (t *segmentTable) isInert(r rune) bool {
	if r == utf8.RuneError {
		return true
	}
	return r >= 0 && r < inertRuneLimit && t.inert[r/64]&(uint64(1)<<(r%64)) != 0
}

func normalizeSegmented(s string, t *segmentTable, full func(string) string) string {
	var out []byte
	runStart := -1
	flush := func(end int) {
		run := s[runStart:end]
		var normalized string
		switch r, size := utf8.DecodeRuneInString(run); {
		case size == len(run) && r < inertRuneLimit:
			normalized = t.single[r]
		case isPrintableASCII(run):
			normalized = run
		default:
			normalized = full(run)
		}
		if out == nil && normalized != run {
			out = make([]byte, 0, len(s))
			out = append(out, s[:runStart]...)
		}
		if out != nil {
			out = append(out, normalized...)
		}
		runStart = -1
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		invalid := r == utf8.RuneError && size == 1
		if !invalid && !t.isInert(r) {
			if runStart < 0 {
				runStart = i
			}
			i += size
			continue
		}
		if runStart >= 0 {
			flush(i)
		}
		if invalid {
			if out == nil {
				out = make([]byte, 0, len(s))
				out = append(out, s[:i]...)
			}
			out = utf8.AppendRune(out, utf8.RuneError)
		} else if out != nil {
			out = append(out, s[i:i+size]...)
		}
		i += size
	}
	if runStart >= 0 {
		flush(len(s))
	}
	if out == nil {
		return s
	}
	return string(out)
}
