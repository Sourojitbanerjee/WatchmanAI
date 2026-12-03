// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

// ResponseMatch describes one prompt-injection detection on response/inbound text.
type ResponseMatch struct {
	PatternName   string `json:"pattern_name"`
	MatchText     string `json:"match_text"`
	Position      int    `json:"position"`
	ViewLabel     string `json:"view_label,omitempty"`
	Action        string `json:"action,omitempty"`
	Bundle        string `json:"bundle,omitempty"`
	BundleVersion string `json:"bundle_version,omitempty"`
	Immutable     bool   `json:"immutable,omitempty"`
}

// ResponseScanResult summarizes prompt-injection and Zalgo stego analysis.
type ResponseScanResult struct {
	Clean                bool            `json:"clean"`
	Matches              []ResponseMatch `json:"matches,omitempty"`
	WarnedMatches        []ResponseMatch `json:"warned_matches,omitempty"`
	SuppressedMatches    []ResponseMatch `json:"-"`
	TransformedContent   string          `json:"transformed_content,omitempty"`
	InspectionIncomplete bool            `json:"inspection_incomplete,omitempty"`
	ScanError            string          `json:"scan_error,omitempty"`
	StegoDetected        bool            `json:"stego_detected,omitempty"`
	StegoDensity         int             `json:"stego_density,omitempty"`
}

// Failed reports whether response scanning failed closed due to an error.
func (r ResponseScanResult) Failed() bool {
	return r.ScanError != ""
}

// Findings converts response scan findings into unified redacted Findings.
func (r ResponseScanResult) Findings(location string) []finding.Finding {
	out := make([]finding.Finding, 0, len(r.Matches)+len(r.WarnedMatches)+1)
	appendItem := func(m ResponseMatch, action string) {
		out = append(out, finding.Finding{
			ID:        finding.DeterministicID("response", location, m.PatternName, m.ViewLabel, fmt.Sprint(m.Position)),
			Scanner:   "response_scan",
			RuleID:    m.PatternName,
			Category:  finding.CategoryPromptInjection,
			Severity:  config.SeverityHigh,
			Action:    action,
			Location:  location,
			Position:  m.Position,
			ViewLabel: m.ViewLabel,
			Reason:    fmt.Sprintf("prompt injection pattern %q matched (%s)", m.PatternName, m.ViewLabel),
			Immutable: m.Immutable,
		})
	}
	for _, m := range r.Matches {
		act := m.Action
		if act == "" {
			act = config.ActionBlock
		}
		appendItem(m, act)
	}
	for _, m := range r.WarnedMatches {
		appendItem(m, config.ActionWarn)
	}
	if r.StegoDetected {
		out = append(out, finding.Finding{
			ID:        finding.DeterministicID("response", location, "zalgo_stego", fmt.Sprint(r.StegoDensity)),
			Scanner:   "response_scan",
			RuleID:    "Text Steganography (Zalgo)",
			Category:  finding.CategoryUnicode,
			Severity:  config.SeverityMedium,
			Action:    config.ActionWarn,
			Location:  location,
			Reason:    fmt.Sprintf("excessive Unicode combining marks (density=%d >= %d)", r.StegoDensity, normalize.ZalgoSuspiciousThreshold),
		})
	}
	return out
}

// ScanResponse evaluates text for prompt-injection payloads and steganography.
func (s *Scanner) ScanResponse(ctx context.Context, content string) ResponseScanResult {
	return s.ScanResponseWithSuppress(ctx, content, "", nil)
}

// ScanResponseWithSuppress scans content while applying domain exemptions and
// explicit suppression rules ONLY to configurable rules (immutable core rules remain active).
func (s *Scanner) ScanResponseWithSuppress(ctx context.Context, content, host string, suppress []config.SuppressEntry) ResponseScanResult {
	return s.scanResponseInternal(ctx, content, host, suppress, true)
}

func (s *Scanner) scanResponseInternal(ctx context.Context, content, host string, suppress []config.SuppressEntry, allowStrip bool) ResponseScanResult {
	if ctx != nil && ctx.Err() != nil {
		return ResponseScanResult{Clean: false, ScanError: "request context cancelled"}
	}
	if s == nil {
		return ResponseScanResult{Clean: true}
	}
	normHost := destination.NormalizeHost(host)
	if normHost != "" && destination.MatchesDomainList(normHost, s.responseExemptDomains) {
		return ResponseScanResult{Clean: true}
	}
	if s.responseMaxScanBytes > 0 && int64(len(content)) > s.responseMaxScanBytes {
		return ResponseScanResult{
			Clean:                false,
			ScanError:            fmt.Sprintf("response body size %d exceeds max_scan_bytes %d", len(content), s.responseMaxScanBytes),
			InspectionIncomplete: true,
		}
	}

	density := normalize.ZalgoDensity(content)
	stegoDetected := density >= normalize.ZalgoSuspiciousThreshold

	type viewEntry struct {
		text      string
		label     string
		rewritable bool
	}

	var views []viewEntry
	addView := func(text, label string, rewritable bool) {
		if text == "" {
			return
		}
		for _, existing := range views {
			if existing.text == text && !rewritable {
				return
			}
		}
		views = append(views, viewEntry{text: text, label: label, rewritable: rewritable})
	}

	addView(content, "raw", true)
	matchedNorm := normalize.ForMatching(content)
	addView(matchedNorm, "for_matching", true)
	if spaced := normalize.ForMatchingSpaced(content); spaced != matchedNorm {
		addView(spaced, "invisible_spaced", true)
	}
	if folded := normalize.FoldVowels(matchedNorm); folded != matchedNorm {
		addView(folded, "vowel_folded", false)
	}

	memo := newDecodingMemo(true)
	addDecodedViews := func(decoded []decodedResult, prefix string) {
		for _, d := range decoded {
			normD := normalize.ForMatching(d.text)
			addView(normD, prefix+d.encoding+"_decoded", false)
			if folded := normalize.FoldVowels(normD); folded != normD {
				addView(folded, prefix+d.encoding+"_decoded:vowel_folded", false)
			}
		}
	}
	addDecodedViews(memo.decode(content, true), "")
	if matchedNorm != content {
		addDecodedViews(memo.decode(matchedNorm, false), "norm:")
	}
	seenSeg := make(map[string]struct{}, 32)
	walkTextDLPSegments(content, func(seg string, _ int) bool {
		if len(seg) < minSegmentDecodeLen {
			return true
		}
		if _, dup := seenSeg[seg]; dup {
			return true
		}
		seenSeg[seg] = struct{}{}
		addDecodedViews(memo.decode(seg, true), "segment:")
		return !memo.inspectionIncomplete
	})

	isSuppressed := func(ruleName string) bool {
		for _, sup := range suppress {
			if strings.EqualFold(sup.Rule, ruleName) && (sup.Path == "*" || sup.Path == "" || normHost == "" || destination.MatchDomain(normHost, sup.Path)) {
				return true
			}
		}
		return false
	}

	var enforced []ResponseMatch
	var warned []ResponseMatch
	var suppressed []ResponseMatch

	runPatternSet := func(patterns []compiledResponsePattern, isCore bool) {
		for _, p := range patterns {
			if ctx != nil && ctx.Err() != nil {
				return
			}
			for _, v := range views {
				loc := p.re.FindStringIndex(v.text)
				if loc == nil {
					continue
				}
				snippet := v.text[loc[0]:loc[1]]
				if len(snippet) > 100 {
					snippet = snippet[:100]
				}
				m := ResponseMatch{
					PatternName:   p.name,
					MatchText:     snippet,
					Position:      loc[0],
					ViewLabel:     v.label,
					Action:        p.action,
					Bundle:        p.bundle,
					BundleVersion: p.bundleVersion,
					Immutable:     isCore,
				}
				if !isCore && isSuppressed(p.name) {
					suppressed = append(suppressed, m)
					break
				}
				if !isCore && (p.action == config.ActionWarn || p.action == config.ActionAllow) {
					warned = append(warned, m)
					break
				}
				enforced = append(enforced, m)
				break
			}
		}
	}

	// Immutable core injection patterns ALWAYS evaluate regardless of response_scanning.enabled,
	// with block enforcement unless the caller explicitly strips/handles it.
	runPatternSet(s.core.responsePatterns, true)
	if s.responseEnabled {
		runPatternSet(s.responsePatterns, false)
	}

	dedup := func(in []ResponseMatch) []ResponseMatch {
		seen := make(map[string]int, len(in))
		var out []ResponseMatch
		for _, m := range in {
			if idx, ok := seen[m.PatternName]; ok {
				if m.Immutable && !out[idx].Immutable {
					out[idx] = m
				}
				continue
			}
			seen[m.PatternName] = len(out)
			out = append(out, m)
		}
		return out
	}
	enforced = dedup(enforced)
	warned = dedup(warned)

	res := ResponseScanResult{
		Clean:                len(enforced) == 0,
		Matches:              enforced,
		WarnedMatches:        warned,
		SuppressedMatches:    suppressed,
		InspectionIncomplete: memo.inspectionIncomplete,
		StegoDetected:        stegoDetected,
		StegoDensity:         density,
	}

	if allowStrip && !res.Clean && s.responseAction == config.ActionStrip {
		if stripped, ok := s.stripResponseContent(ctx, content, host, suppress, enforced); ok {
			res.TransformedContent = stripped
		}
	}
	return res
}

func (s *Scanner) stripResponseContent(ctx context.Context, content, host string, suppress []config.SuppressEntry, matches []ResponseMatch) (string, bool) {
	if len(matches) == 0 {
		return content, true
	}
	// Only safely strip raw-mappable matches (cannot safely splice offsets from
	// decoded base64/UTF-16 strings directly back into encoded outer text).
	type span struct {
		start, end int
		name       string
	}
	var spans []span
	for _, m := range matches {
		if m.ViewLabel != "raw" {
			return "", false
		}
		for _, p := range append(append([]compiledResponsePattern(nil), s.core.responsePatterns...), s.responsePatterns...) {
			if p.name != m.PatternName {
				continue
			}
			for _, loc := range p.re.FindAllStringIndex(content, -1) {
				spans = append(spans, span{start: loc[0], end: loc[1], name: p.name})
			}
		}
	}
	if len(spans) == 0 {
		return "", false
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start == spans[j].start {
			return spans[i].end > spans[j].end
		}
		return spans[i].start < spans[j].start
	})
	var b strings.Builder
	end := 0
	for i := 0; i < len(spans); i++ {
		sp := spans[i]
		for i+1 < len(spans) && spans[i+1].start < sp.end {
			i++
			if spans[i].end > sp.end {
				sp.end = spans[i].end
			}
		}
		b.WriteString(content[end:sp.start])
		fmt.Fprintf(&b, "[REDACTED: %s]", sp.name)
		end = sp.end
	}
	b.WriteString(content[end:])
	candidate := b.String()

	// Re-scan stripped output without triggering infinite recursion: fail closed
	// if any injection pattern or decoded payload still triggers.
	recheck := s.scanResponseInternal(ctx, candidate, host, suppress, false)
	if !recheck.Clean || recheck.Failed() {
		return "", false
	}
	return candidate, true
}
