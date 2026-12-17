// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/hex"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/seedprotect"
)

// TextDLPOption customizes a ScanTextForDLP invocation.
type TextDLPOption func(*textDLPOptions)

type textDLPOptions struct {
	host    string
	inbound bool
}

// WithHost supplies a destination/source hostname so non-core ExemptDomains apply.
func WithHost(host string) TextDLPOption {
	return func(o *textDLPOptions) { o.host = host }
}

// WithInbound marks the text scan as inbound (retains partial-view policy without outbound strict completeness refusal).
func WithInbound() TextDLPOption {
	return func(o *textDLPOptions) { o.inbound = true }
}

// ScanTextForDLP scans arbitrary text across raw, Unicode-normalized,
// whitespace-collapsed, dotless-hostname, JSON-string-extracted, recursive
// multi-layer decoded, segment-deduplicated, and split-hex views.
func (s *Scanner) ScanTextForDLP(ctx context.Context, text string, opts ...TextDLPOption) TextDLPResult {
	if s == nil || text == "" {
		return TextDLPResult{Clean: true}
	}
	var cfg textDLPOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	memo := newDecodingMemo(cfg.inbound)
	var rawMatches []TextDLPMatch

	// 1. Canary tokens always run across raw/decoded/segment views.
	rawMatches = append(rawMatches, s.scanCanaryText(text, memo)...)

	// Official AWS documentation examples are carved out only when documentation
	// markers appear outside the example credential span.
	dlpText := redactOfficialAWSExampleCredentialsForDocs(text)

	// 2. Scan with immutable core floor AND configured patterns across views.
	rawMatches = append(rawMatches, s.scanPatternSetText(ctx, dlpText, memo, cfg, true)...)
	if s.dlpEnabled {
		rawMatches = append(rawMatches, s.scanPatternSetText(ctx, dlpText, memo, cfg, false)...)
	}

	// 3. Scan environment variables, secrets file, and BIP-39 seed phrases.
	cleaned := memo.normalize(dlpText)
	rawMatches = append(rawMatches, s.scanKnownAndSeedsText(dlpText, cleaned, memo)...)

	// 4. Outbound completeness accounting across unique segments of primary views.
	if !cfg.inbound {
		noteTextSegmentDecodeBudget([]string{dlpText, cleaned}, memo)
	}

	return buildTextDLPResult(rawMatches, memo.inspectionIncomplete)
}

func (s *Scanner) scanPatternSetText(ctx context.Context, text string, memo *decodingMemo, opts textDLPOptions, coreOnly bool) []TextDLPMatch {
	patterns := s.dlpPatterns
	if coreOnly {
		patterns = s.core.dlpPatterns
	}
	if len(patterns) == 0 {
		return nil
	}
	var matches []TextDLPMatch

	cleaned := memo.normalize(text)
	matches = append(matches, matchPatternsInView(cleaned, encodingPlain, "dlp_normalized", opts.host, patterns, "", nil)...)

	if text != cleaned {
		matches = append(matches, matchPatternsInView(text, encodingPlain, "raw", opts.host, patterns, "", nil)...)
	}

	// Whitespace-compacted view catches secrets split by spaces/newlines/tabs.
	if compacted, offsets := memo.compactWhitespace(cleaned); compacted != cleaned && offsets != nil {
		matches = append(matches, matchPatternsInView(compacted, "whitespace", "whitespace_compacted", opts.host, patterns, cleaned, offsets)...)
	}

	// Dotless view catches keys split across subdomain labels.
	if strings.ContainsRune(cleaned, '.') {
		dotless := strings.ReplaceAll(cleaned, ".", "")
		if dotless != cleaned {
			matches = append(matches, matchPatternsInView(dotless, "subdomain", "dotless_hostname", opts.host, patterns, "", nil)...)
		}
	}

	// Bounded JSON string extraction for multi-field / escaped JSON payloads.
	if jsonStrings, _ := extractJSONStringValues(text, maxDecodeCandidates); len(jsonStrings) > 0 {
		for _, val := range jsonStrings {
			if ctx != nil && ctx.Err() != nil {
				break
			}
			normVal := memo.normalize(val)
			matches = append(matches, matchPatternsInView(normVal, encodingPlain, "json_string", opts.host, patterns, "", nil)...)
			if len(normVal) >= minSegmentDecodeLen {
				for _, d := range memo.decode(normVal, true) {
					matches = append(matches, matchPatternsInView(memo.normalize(d.text), d.encoding, d.encoding+"_decoded:json", opts.host, patterns, "", nil)...)
				}
			}
		}
	}

	// Bounded cross-fragment reassembly of adjacent JSON string values.
	if jsonStrings, _ := extractJSONStringValues(text, maxDecodeCandidates); len(jsonStrings) > 1 {
		for _, joined := range reassembleAdjacentJSONStrings(jsonStrings) {
			if ctx != nil && ctx.Err() != nil {
				break
			}
			normJoined := memo.normalize(joined)
			matches = append(matches, matchPatternsInView(normJoined, encodingPlain, "json_fragment_join", opts.host, patterns, "", nil)...)
			if len(normJoined) >= minSegmentDecodeLen {
				for _, d := range memo.decode(normJoined, true) {
					matches = append(matches, matchPatternsInView(memo.normalize(d.text), d.encoding, d.encoding+"_decoded:json_fragment_join", opts.host, patterns, "", nil)...)
				}
			}
		}
	}

	// Bounded recursive fixpoint decoding over whole text.
	for _, d := range memo.decode(cleaned, true) {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		normD := memo.normalize(d.text)
		matches = append(matches, matchPatternsInView(normD, d.encoding, d.encoding+"_decoded", opts.host, patterns, "", nil)...)
	}
	if text != cleaned && normalize.ContainsTags(text) {
		for _, d := range memo.decode(text, true) {
			if ctx != nil && ctx.Err() != nil {
				break
			}
			matches = append(matches, matchPatternsInView(memo.normalize(d.text), d.encoding, d.encoding+"_decoded:raw", opts.host, patterns, "", nil)...)
		}
	}

	// Segment-level decoding with per-view seenClean deduplication.
	matches = append(matches, s.decodePositionedTextSegments(ctx, cleaned, memo, opts.host, patterns, "dlp_normalized")...)
	if htmlView, _ := decodeHTMLEntitiesChecked(cleaned); htmlView != cleaned && htmlView != "" {
		matches = append(matches, s.decodePositionedTextSegments(ctx, htmlView, memo, opts.host, patterns, "html_decoded")...)
	}

	// Split-hex runs across consecutive delimited hex pieces at both nibble alignments.
	matches = append(matches, decodeSplitHexRuns(cleaned, memo, opts.host, patterns)...)

	return matches
}

func (s *Scanner) decodePositionedTextSegments(ctx context.Context, viewText string, memo *decodingMemo, host string, patterns []compiledDLPPattern, viewLabel string) []TextDLPMatch {
	var matches []TextDLPMatch
	seenClean := make(map[string]struct{}, 64)

	walkTextDLPSegments(viewText, func(seg string, start int) bool {
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		if _, dup := seenClean[seg]; dup {
			return true
		}
		memo.recordKeywordSource(seg, viewLabel)
		if len(seg) < minSegmentDecodeLen {
			seenClean[seg] = struct{}{}
			return true
		}

		segHasRawMatch := false
		for _, d := range memo.decode(seg, true) {
			normD := memo.normalize(d.text)
			segMatches, regexHit := matchPatternsInSegmentView(normD, d.encoding, d.encoding+"_decoded:segment", host, patterns, viewText, start, len(seg))
			if regexHit {
				segHasRawMatch = true
			}
			if len(segMatches) > 0 {
				matches = append(matches, segMatches...)
			}
		}
		if !segHasRawMatch {
			seenClean[seg] = struct{}{}
		}
		return true
	})

	return matches
}

func decodeSplitHexRuns(text string, memo *decodingMemo, host string, patterns []compiledDLPPattern) []TextDLPMatch {
	var matches []TextDLPMatch
	for _, run := range adjacentHexRuns(textDLPFlatSegments(text)) {
		for offset := range 2 {
			body := run[offset:]
			body = body[:len(body)-len(body)%2]
			if len(body) < minSegmentDecodeLen {
				continue
			}
			decoded, err := hex.DecodeString(body)
			if err != nil || len(decoded) == 0 {
				continue
			}
			d := memo.normalize(string(decoded))
			matches = append(matches, matchPatternsInView(d, encodingHex, "split_hex", host, patterns, "", nil)...)
		}
	}
	return matches
}

func (s *Scanner) scanKnownAndSeedsText(rawText, cleaned string, memo *decodingMemo) []TextDLPMatch {
	var matches []TextDLPMatch
	checkKnown := func(viewText, label string) {
		matches = append(matches, matchKnownSecrets(s.envSecrets, viewText, label)...)
		matches = append(matches, matchKnownSecrets(s.fileSecrets, viewText, label)...)
	}

	checkKnown(cleaned, "dlp_normalized")
	if rawText != cleaned {
		checkKnown(rawText, "raw")
	}

	if s.seedEnabled {
		for _, sm := range seedprotect.DetectSpans(cleaned, s.seedMinWords, s.seedVerifyChecksum) {
			matches = append(matches, TextDLPMatch{
				PatternName:      "BIP-39 Seed Phrase",
				Severity:         config.SeverityCritical,
				Action:           config.ActionBlock,
				ViewLabel:        "dlp_normalized",
				Position:         sm.Start,
				RedactedEvidence: "bip39:" + finding.RedactValue(cleaned[sm.Start:sm.End]),
			})
		}
	}

	for _, d := range memo.decode(cleaned, true) {
		normD := memo.normalize(d.text)
		checkKnown(normD, d.encoding+"_decoded")
		if s.seedEnabled {
			for _, sm := range seedprotect.DetectSpans(d.text, s.seedMinWords, s.seedVerifyChecksum) {
				matches = append(matches, TextDLPMatch{
					PatternName:      "BIP-39 Seed Phrase",
					Severity:         config.SeverityCritical,
					Action:           config.ActionBlock,
					Encoded:          d.encoding,
					ViewLabel:        d.encoding + "_decoded",
					Position:         sm.Start,
					RedactedEvidence: "bip39:" + finding.RedactValue(d.text[sm.Start:sm.End]),
				})
			}
		}
	}
	return matches
}

func matchPatternsInView(viewText, enc, viewLabel, host string, patterns []compiledDLPPattern, joinedSource string, joinedOffsets []int) []TextDLPMatch {
	m, _ := matchPatternsCore(viewText, enc, viewLabel, host, patterns, viewText, 0, len(viewText), joinedSource, joinedOffsets)
	return m
}

func matchPatternsInSegmentView(segDecoded, enc, viewLabel, host string, patterns []compiledDLPPattern, contextText string, segStart, segLen int) ([]TextDLPMatch, bool) {
	return matchPatternsCore(segDecoded, enc, viewLabel, host, patterns, contextText, segStart, segLen, "", nil)
}

func matchPatternsCore(viewText, enc, viewLabel, host string, patterns []compiledDLPPattern, contextText string, ctxStart, ctxLen int, joinedSource string, joinedOffsets []int) ([]TextDLPMatch, bool) {
	if viewText == "" {
		return nil, false
	}
	var matches []TextDLPMatch
	anyRawHit := false

	for i := range patterns {
		p := &patterns[i]
		if p.isExemptHost(host) {
			continue
		}
		locs := p.re.FindAllStringIndex(viewText, -1)
		if len(locs) == 0 && !p.wifOverlapRetry {
			continue
		}
		if len(locs) > 0 {
			anyRawHit = true
		}

		// Try standard/validator-checked spans (supporting multiple matches so
		// an invalid decoy never suppresses a genuine token later in text).
		if start, end, ok := findAcceptedPatternSpan(viewText, p, locs, joinedSource, joinedOffsets); ok {
			if len(p.keywords) == 0 || keywordsMatchNear(contextText, ctxStart, ctxLen, start, end, p.keywords, p.keywordWindow) {
				matches = append(matches, TextDLPMatch{
					PatternName:      p.name,
					Severity:         p.severity,
					Action:           p.action,
					Encoded:          enc,
					ViewLabel:        viewLabel,
					Position:         start,
					RedactedEvidence: finding.RedactValue(viewText[start:end]),
					Immutable:        p.core,
					Informational:    p.action == config.ActionWarn || p.action == config.ActionAllow,
				})
			}
		}
	}

	return matches, anyRawHit
}

func findAcceptedPatternSpan(text string, p *compiledDLPPattern, locs [][]int, joinedSource string, joinedOffsets []int) (int, int, bool) {
	if p.wifOverlapRetry {
		for _, pos := range wifOverlappingLocations(text) {
			sub := text[pos[0]:pos[1]]
			if validateWIF(sub) {
				return pos[0], pos[1], true
			}
		}
	}

	for _, loc := range locs {
		start, end := loc[0], loc[1]
		cand := text[start:end]
		if p.joinedValidate != nil && joinedOffsets != nil {
			if !p.joinedValidate(text, start, end, joinedSource, joinedOffsets) {
				continue
			}
		}
		if p.genericCard {
			digits := stripNonDigits(cand)
			if isPublicTestPAN(digits) || !validateLuhn(cand) {
				continue
			}
		} else if p.validate != nil && !p.validate(cand) {
			continue
		}
		if p.regex == config.AWSAccessIDRegex && isOfficialAWSExampleDocSpan(text, cand, start, end) {
			continue
		}
		return start, end, true
	}
	return 0, 0, false
}

func wifOverlappingLocations(text string) [][]int {
	var locs [][]int
	for i := 0; i < len(text); i++ {
		if (text[i] == '5' && i+wifUncompressedLen <= len(text)) ||
			((text[i] == 'K' || text[i] == 'L') && i+wifCompressedLen <= len(text)) {
			n := wifUncompressedLen
			if text[i] != '5' {
				n = wifCompressedLen
			}
			sub := text[i : i+n]
			if wifRegexAnchored.MatchString(sub) {
				locs = append(locs, []int{i, i + n})
			}
		}
	}
	return locs
}

func stripNonDigits(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func keywordsMatchNear(contextText string, ctxStart, ctxLen, matchStart, matchEnd int, keywords []string, window int) bool {
	if len(keywords) == 0 {
		return true
	}
	if ctxLen == len(contextText) && ctxStart == 0 {
		lo := max(matchStart-window, 0)
		hi := min(matchEnd+window, len(contextText))
		region := strings.ToLower(contextText[lo:hi])
		for _, kw := range keywords {
			if strings.Contains(region, kw) {
				return true
			}
		}
		return false
	}
	// Segment context: check window around [ctxStart, ctxStart+ctxLen) in contextText.
	lo := max(ctxStart-window, 0)
	hi := min(ctxStart+ctxLen+window, len(contextText))
	region := strings.ToLower(contextText[lo:hi])
	for _, kw := range keywords {
		if strings.Contains(region, kw) {
			return true
		}
	}
	return false
}

func deduplicateTextDLPMatches(matches []TextDLPMatch) []TextDLPMatch {
	if len(matches) <= 1 {
		return matches
	}
	type key struct {
		name    string
		encoded string
		info    bool
	}
	seen := make(map[key]int, len(matches))
	out := make([]TextDLPMatch, 0, len(matches))
	for _, m := range matches {
		k := key{name: m.PatternName, encoded: m.Encoded, info: m.Informational}
		if idx, exists := seen[k]; exists {
			if m.Immutable && !out[idx].Immutable {
				out[idx] = m
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, m)
	}
	return out
}

func buildTextDLPResult(raw []TextDLPMatch, incomplete bool) TextDLPResult {
	deduped := deduplicateTextDLPMatches(raw)
	var res TextDLPResult
	res.InspectionIncomplete = incomplete
	for _, m := range deduped {
		if m.Informational {
			res.Informational = append(res.Informational, m)
		} else {
			res.Matches = append(res.Matches, m)
		}
	}
	res.Clean = len(res.Matches) == 0 && !incomplete
	return res
}
