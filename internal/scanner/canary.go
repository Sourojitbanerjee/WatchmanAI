// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

type compiledCanaryToken struct {
	name            string
	digest          string
	normalizedLower string
	canonicalLower  string
	rawValue        string
}

func compileCanaryTokens(cfg config.CanaryTokens) ([]compiledCanaryToken, error) {
	if !cfg.Enabled || len(cfg.Tokens) == 0 {
		return nil, nil
	}
	out := make([]compiledCanaryToken, 0, len(cfg.Tokens))
	seen := make(map[string]struct{}, len(cfg.Tokens))
	for _, token := range cfg.Tokens {
		val := strings.TrimSpace(token.Value)
		if val == "" && token.EnvVar != "" {
			val = strings.TrimSpace(os.Getenv(token.EnvVar))
		}
		norm := strings.ToLower(normalize.ForDLP(val))
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		sum := sha256.Sum256([]byte(norm))
		out = append(out, compiledCanaryToken{
			name:            token.Name,
			digest:          fmt.Sprintf("%x", sum[:6]),
			normalizedLower: norm,
			canonicalLower:  strings.ToLower(canonicalizeCanaryText(norm)),
			rawValue:        val,
		})
	}
	return out, nil
}

func canonicalizeCanaryText(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '.', '/', '\\', '?', '&', '=', ' ', '\t', '\n', '\r',
			':', ';', ',', '-', '_', '@', '%', '+', '#':
			return -1
		}
		return r
	}, s)
}

func (s *Scanner) scanCanaryText(text string, memo *decodingMemo) []TextDLPMatch {
	if s == nil || len(s.canaryTokens) == 0 || text == "" {
		return nil
	}
	cleaned := memo.normalize(text)
	if cleaned == "" && !normalize.ContainsTags(text) {
		return nil
	}

	var matches []TextDLPMatch
	checkView := func(v, enc, viewLabel string) {
		if v == "" {
			return
		}
		matches = append(matches, s.matchCanaryInView(v, enc, false, viewLabel)...)
		if collapsed := canonicalizeCanaryText(v); collapsed != "" && collapsed != v {
			matches = append(matches, s.matchCanaryInView(v, "split", true, viewLabel)...)
		}
		if hasCharacterCodeRun(v) {
			if dec := decodeCharacterCodes(v, 10, ""); dec != "" {
				matches = append(matches, s.matchCanaryInView(dec, encodingDecimal, false, "decimal_decoded:"+viewLabel)...)
			}
		}
	}

	checkView(cleaned, encodingPlain, "dlp_normalized")
	if decoded := IterativeDecode(cleaned); decoded != cleaned {
		checkView(decoded, encodingURL, "url_decoded:dlp_normalized")
	}
	if decoded := iterativePercentDecode(cleaned); decoded != cleaned {
		checkView(decoded, encodingURL, "percent_decoded:dlp_normalized")
	}
	if decoded, _ := decodeHTMLEntitiesChecked(cleaned); decoded != cleaned {
		checkView(decoded, encodingHTML, "html_decoded:dlp_normalized")
	}
	if strings.ContainsRune(cleaned, '.') {
		dotless := strings.ReplaceAll(cleaned, ".", "")
		if dotless != cleaned {
			checkView(dotless, "subdomain", "dotless_hostname:dlp_normalized")
		}
	}

	for _, d := range memo.decode(cleaned, true) {
		normD := d.text
		if d.encoding == encodingUnicodeTags {
			normD = memo.normalize(d.text)
		}
		checkView(normD, d.encoding, d.encoding+"_decoded:dlp_normalized")
	}
	if normalize.ContainsTags(text) {
		for _, d := range memo.decode(text, true) {
			checkView(memo.normalize(d.text), d.encoding, d.encoding+"_decoded:raw")
		}
	}

	walkUniqueTextSegments(cleaned, memo, "canary_segment", func(seg string, _ int) (bool, bool) {
		matched := false
		for _, d := range memo.decode(seg, true) {
			m := s.matchCanaryInView(memo.normalize(d.text), d.encoding, false, d.encoding+"_decoded:segment")
			if len(m) > 0 {
				matched = true
				matches = append(matches, m...)
			}
		}
		return matched, false
	})

	return deduplicateTextDLPMatches(matches)
}

func (s *Scanner) matchCanaryInView(viewText, enc string, canonical bool, viewLabel string) []TextDLPMatch {
	haystack := strings.ToLower(viewText)
	if canonical {
		haystack = strings.ToLower(canonicalizeCanaryText(haystack))
		if haystack == "" {
			return nil
		}
	}
	var matches []TextDLPMatch
	for _, tok := range s.canaryTokens {
		needle := tok.normalizedLower
		if canonical {
			needle = tok.canonicalLower
		}
		if needle == "" {
			continue
		}
		if pos := strings.Index(haystack, needle); pos >= 0 {
			matches = append(matches, TextDLPMatch{
				PatternName:      "Canary Token (" + tok.name + ")",
				Severity:         config.SeverityCritical,
				Action:           config.ActionBlock,
				Encoded:          enc,
				ViewLabel:        viewLabel,
				Position:         pos,
				RedactedEvidence: "canary#" + tok.digest + ":" + finding.RedactValue(tok.rawValue),
				Immutable:        true,
			})
		}
	}
	return matches
}
