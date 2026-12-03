// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package finding defines Watchman's unified, redacted detection finding model.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Category classifies a detection finding across URL, text, file, and rule surfaces.
type Category string

const (
	CategoryDLP             Category = "dlp"
	CategorySSRF            Category = "ssrf"
	CategorySSRFMetadata    Category = "ssrf_metadata"
	CategoryPromptInjection Category = "prompt_injection"
	CategoryUnicode         Category = "unicode"
	CategorySkill           Category = "skill"
	CategoryCanary          Category = "canary"
	CategoryEntropy         Category = "entropy"
	CategoryAllowlist       Category = "allowlist"
	CategoryBlocklist       Category = "blocklist"
	CategoryParser          Category = "parser"
	CategoryScheme          Category = "scheme"
	CategoryCRLF            Category = "crlf"
	CategoryTraversal       Category = "traversal"
	CategoryRateLimit       Category = "ratelimit"
	CategoryDataBudget      Category = "databudget"
	CategoryRuleBundle      Category = "rule_bundle"
	CategoryContext         Category = "context"
)

// Finding describes a single security detection with safe redacted evidence.
type Finding struct {
	ID               string            `json:"id"`
	Scanner          string            `json:"scanner"`
	RuleID           string            `json:"rule_id"`
	Category         Category          `json:"category"`
	Severity         string            `json:"severity"`
	Action           string            `json:"action"`
	Location         string            `json:"location"`
	Position         int               `json:"position,omitempty"`
	Line             int               `json:"line,omitempty"`
	Col              int               `json:"col,omitempty"`
	ViewLabel        string            `json:"view_label,omitempty"`
	Reason           string            `json:"reason"`
	Confidence       string            `json:"confidence,omitempty"`
	RedactedEvidence string            `json:"redacted_evidence,omitempty"`
	PolicyKnob       string            `json:"policy_knob,omitempty"`
	Immutable        bool              `json:"immutable,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

// DeterministicID computes a stable 16-hex identifier from canonical finding inputs.
func DeterministicID(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{'\x00'})
		}
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// RedactValue masks potentially secret material so logs and JSON findings never
// expose credential bodies.
func RedactValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 10 {
		return "[REDACTED]"
	}
	return trimmed[:4] + "...[REDACTED]"
}
