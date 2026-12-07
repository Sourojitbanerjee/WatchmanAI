// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package redact provides secret-safe redaction utilities for HTTP headers,
// URLs, JSON payloads, and structured error/audit logs. It delegates credential
// classification to Watchman's Phase 2 scanner and finding packages rather than
// duplicating detection regexes.
package redact

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

var sensitiveHeaderNames = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"api-key":             {},
	"x-token":             {},
	"x-auth-token":        {},
	"x-goog-api-key":      {},
	"private-token":       {},
	"job-token":           {},
	"x-secret-key":        {},
}

var sensitiveQueryParams = map[string]struct{}{
	"token":                {},
	"access_token":         {},
	"id_token":             {},
	"refresh_token":        {},
	"api_key":              {},
	"apikey":               {},
	"key":                  {},
	"secret":               {},
	"password":             {},
	"passwd":               {},
	"auth":                 {},
	"authorization":        {},
	"sig":                  {},
	"x-amz-security-token": {},
	"x-amz-signature":      {},
	"credential":           {},
	"private_key":          {},
}

// Placeholder formats a deterministic per-request redaction placeholder.
func Placeholder(patternName string, seq int) string {
	return fmt.Sprintf("<watchman:%s:%d>", sanitizeLabel(patternName), seq)
}

func sanitizeLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "secret"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "secret"
	}
	return b.String()
}

// IsSensitiveHeader reports whether a header name should be masked in logs.
func IsSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if _, ok := sensitiveHeaderNames[lower]; ok {
		return true
	}
	return strings.Contains(lower, "token") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "credential") ||
		strings.Contains(lower, "api-key")
}

// HeaderValue masks sensitive header values while preserving non-sensitive metadata
// (for example authentication scheme names like "Bearer [REDACTED]").
func HeaderValue(name, value string) string {
	if !IsSensitiveHeader(name) {
		return SanitizeLogString(value)
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	if strings.EqualFold(name, "authorization") || strings.EqualFold(name, "proxy-authorization") {
		if scheme, rest, ok := strings.Cut(trimmed, " "); ok && rest != "" && len(scheme) <= 24 {
			return SanitizeLogString(scheme) + " [REDACTED]"
		}
	}
	return "[REDACTED]"
}

// Headers returns a redacted copy of headers safe for logs and diagnostics.
func Headers(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for name, vals := range h {
		redacted := make([]string, len(vals))
		for i, v := range vals {
			redacted[i] = HeaderValue(name, v)
		}
		out[name] = strings.Join(redacted, ", ")
	}
	return out
}

// URL strips userinfo and masks sensitive query parameter values so logged URLs
// cannot leak credentials.
func URL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "<invalid-url>"
	}
	if parsed.Opaque != "" {
		return parsed.Scheme + ":[REDACTED]"
	}
	if parsed.User != nil {
		parsed.User = url.User("[REDACTED]")
	}
	if parsed.RawQuery != "" {
		q := parsed.Query()
		changed := false
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lower := strings.ToLower(k)
			if _, ok := sensitiveQueryParams[lower]; ok || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "password") {
				q.Set(k, "[REDACTED]")
				changed = true
			}
		}
		if changed {
			parsed.RawQuery = q.Encode()
		}
	}
	parsed.Fragment = ""
	return parsed.String()
}

// StringWithScanner runs sc.ScanTextForDLP on text and substitutes matched
// tokens with per-call sequential placeholders without duplicating scanner regexes.
func StringWithScanner(ctx context.Context, sc *scanner.Scanner, text string) (string, int) {
	counters := make(map[string]int)
	return redactString(ctx, sc, text, counters)
}

func redactString(ctx context.Context, sc *scanner.Scanner, text string, counters map[string]int) (string, int) {
	if sc == nil || text == "" {
		return text, 0
	}
	res := sc.ScanTextForDLP(ctx, text)
	if res.Clean && !res.InspectionIncomplete {
		return text, 0
	}
	if res.InspectionIncomplete || len(res.Matches) == 0 {
		counters["incomplete"]++
		return Placeholder("incomplete", counters["incomplete"]), 1
	}

	// Narrow replacement per whitespace/key-value segment when feasible so benign
	// surrounding context remains useful.
	count := 0
	out := redactSegmented(ctx, sc, text, counters, &count)
	// Defense in depth: re-scan rewritten output; if any secret still survives
	// (e.g. split across whitespace or JSON/encoding boundaries), redact whole value.
	res2 := sc.ScanTextForDLP(ctx, out)
	if !res2.Clean || res2.InspectionIncomplete {
		pattern := res.Matches[0].PatternName
		counters[pattern]++
		return Placeholder(pattern, counters[pattern]), count + 1
	}
	return out, count
}

var segmentRe = regexp.MustCompile(`[^\s=,&;"']+`)

func redactSegmented(ctx context.Context, sc *scanner.Scanner, text string, counters map[string]int, count *int) string {
	return segmentRe.ReplaceAllStringFunc(text, func(tok string) string {
		r := sc.ScanTextForDLP(ctx, tok)
		if r.Clean && !r.InspectionIncomplete {
			return tok
		}
		pattern := "secret"
		if len(r.Matches) > 0 && r.Matches[0].PatternName != "" {
			pattern = r.Matches[0].PatternName
		}
		counters[pattern]++
		*count++
		return Placeholder(pattern, counters[pattern])
	})
}

// JSONPayload walks a JSON payload recursively (after duplicate-key and depth
// validation) and redacts any string leaf that triggers sc.ScanTextForDLP.
func JSONPayload(ctx context.Context, sc *scanner.Scanner, raw []byte) ([]byte, int, error) {
	if err := jsonscan.ValidateKeys(raw, jsonscan.MaxNestingDepth); err != nil {
		return nil, 0, err
	}
	if sc == nil {
		return slices.Clone(raw), 0, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, 0, err
	}
	count := 0
	counters := make(map[string]int)
	rewritten := redactNode(ctx, sc, doc, &count, counters)
	if count == 0 {
		return slices.Clone(raw), 0, nil
	}
	out, err := json.Marshal(rewritten)
	if err != nil {
		return nil, 0, err
	}
	return out, count, nil
}

func redactNode(ctx context.Context, sc *scanner.Scanner, node any, count *int, counters map[string]int) any {
	switch v := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			out[k] = redactNode(ctx, sc, val, count, counters)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = redactNode(ctx, sc, elem, count, counters)
		}
		return out
	case string:
		out, replaced := redactString(ctx, sc, v, counters)
		*count += replaced
		return out
	default:
		return v
	}
}

var inlineAuthRe = regexp.MustCompile(`(?i)\b(authorization|bearer|basic|token|api[-_]?key|password|secret)\s*[:=]\s*([^\s,;]+)`)

// SanitizeLogString removes CR/LF/control bytes and masks inline credentials.
func SanitizeLogString(s string) string {
	if s == "" {
		return ""
	}
	s = inlineAuthRe.ReplaceAllStringFunc(s, func(match string) string {
		if idx := strings.IndexAny(match, ":="); idx > 0 {
			return match[:idx+1] + " " + finding.RedactValue(match[idx+1:])
		}
		return "[REDACTED]"
	})
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\x00' || (r > 0 && r < 0x20 && r != '\t') || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ErrorMessage sanitizes errors and runs DLP redaction when sc is available.
func ErrorMessage(msg string, sc *scanner.Scanner) string {
	sanitized := SanitizeLogString(msg)
	if sc != nil {
		sanitized, _ = StringWithScanner(context.Background(), sc, sanitized)
	}
	return sanitized
}
