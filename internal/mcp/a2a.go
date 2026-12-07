// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/jsonrpc"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

const maxTrackedCards = 1024

// CardBaseline stores canonical SHA-256 digests of seen A2A Agent Cards for drift detection.
type CardBaseline struct {
	mu     sync.RWMutex
	hashes map[string]string
}

// NewCardBaseline allocates a bounded Agent Card baseline store.
func NewCardBaseline() *CardBaseline {
	return &CardBaseline{hashes: make(map[string]string)}
}

// AgentCard models the core A2A Agent Card document fields while keeping unknown extensions inspectable.
type AgentCard struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	URL         string      `json:"url"`
	Version     string      `json:"version,omitempty"`
	Skills      []CardSkill `json:"skills,omitempty"`
}

// CardSkill describes an advertised skill on an A2A Agent Card.
type CardSkill struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Examples    []string `json:"examples,omitempty"`
}

// LooksLikeAgentCard checks whether JSON payload carries an A2A Agent Card shape.
func LooksLikeAgentCard(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var peek struct {
		Name   string            `json:"name"`
		URL    string            `json:"url"`
		Skills []json.RawMessage `json:"skills"`
	}
	if json.Unmarshal(trimmed, &peek) != nil {
		return false
	}
	return peek.Name != "" && peek.URL != "" && peek.Skills != nil
}

// ScanAgentCard scans an A2A Agent Card for URL/SSRF, prompt injection,
// hidden Unicode, credential leakage, and unexpected card definition drift.
func ScanAgentCard(
	ctx context.Context,
	raw []byte,
	sc *scanner.Scanner,
	cfg config.A2AScanning,
	baseline *CardBaseline,
	cardKey string,
	transport string,
) decision.Decision {
	if !cfg.Enabled || !cfg.ScanAgentCards {
		return decision.Allow(transport, "a2a_card")
	}
	if err := jsonscan.ValidateKeys(raw, jsonscan.MaxNestingDepth); err != nil {
		return decision.Block(transport, "a2a_card", blockreason.MCPParseError, "invalid A2A agent card JSON: "+err.Error())
	}
	d := ScanA2APayload(ctx, raw, sc, cfg, "response", transport)

	if cfg.DetectCardDrift && baseline != nil && cardKey != "" {
		sum := sha256.Sum256(bytes.TrimSpace(raw))
		curr := hex.EncodeToString(sum[:])

		baseline.mu.Lock()
		prev, seen := baseline.hashes[cardKey]
		switch {
		case !seen:
			if len(baseline.hashes) < maxTrackedCards {
				baseline.hashes[cardKey] = curr
			}
		case prev != curr:
			f := finding.Finding{
				ID:       finding.DeterministicID("a2a_card_drift", cardKey, curr),
				Scanner:  "a2a_card",
				RuleID:   "a2a_card_drift",
				Category: finding.CategoryContext,
				Severity: config.SeverityCritical,
				Action:   cfg.Action,
				Location: "a2a:card:" + redact.SanitizeLogString(cardKey),
				Reason:   "A2A agent card changed after baseline registration",
			}
			baseline.mu.Unlock()
			var driftDecision decision.Decision
			if decision.FromAction(cfg.Action) == decision.VerdictWarn {
				driftDecision = decision.Warn(transport, "a2a_card", blockreason.A2ACardDrift, f.Reason, f)
			} else {
				driftDecision = decision.Block(transport, "a2a_card", blockreason.A2ACardDrift, f.Reason, f)
			}
			return decision.Combine(d, driftDecision)
		}
		baseline.mu.Unlock()
	}
	return d
}

// ScanA2APayload performs field-aware security scanning on A2A task/message payloads.
func ScanA2APayload(
	ctx context.Context,
	raw []byte,
	sc *scanner.Scanner,
	cfg config.A2AScanning,
	direction string,
	transport string,
) decision.Decision {
	if !cfg.Enabled {
		return decision.Allow(transport, "a2a")
	}
	fields, err := jsonrpc.ExtractFields(raw, jsonrpc.DefaultMaxDepth, jsonrpc.DefaultMaxNodes)
	if err != nil {
		return decision.Block(transport, "a2a", blockreason.MCPParseError, "malformed A2A payload: "+err.Error())
	}
	if fields.BudgetExceeded {
		return decision.Block(transport, "a2a", blockreason.RequestBodyInspectionLimit, "A2A payload exceeded inspectable node budget")
	}

	action := cfg.Action
	if action == "" {
		action = config.ActionWarn
	}

	var stages []decision.Decision
	if sc != nil {
		for _, uv := range fields.URLs {
			r := sc.Scan(ctx, uv.Value)
			if !r.Allowed {
				d := decision.FromScannerResult(r, uv.Value, transport)
				if direction != "request" && decision.FromAction(action) == decision.VerdictWarn && !hasImmutable(d.Findings) {
					d = decision.Warn(transport, "a2a", d.ReasonCode, d.Summary, d.Findings...)
				}
				stages = append(stages, d)
			}
		}
	}

	var textParts []string
	for _, tv := range fields.Texts {
		if tv.Value == "" {
			continue
		}
		textParts = append(textParts, tv.Value)
		for _, uf := range filescan.ScanText("a2a:"+tv.Path, tv.Value) {
			reason := formatUnicodeFinding(uf)
			rule := "unicode_" + string(uf.Category)
			f := finding.Finding{
				ID:               finding.DeterministicID("a2a_unicode", tv.Path, rule, uf.CodePoint),
				Scanner:          "a2a",
				RuleID:           rule,
				Category:         finding.CategoryUnicode,
				Severity:         string(uf.Severity),
				Action:           action,
				Location:         "a2a:" + tv.Path,
				Reason:           reason,
				RedactedEvidence: uf.CodePoint,
			}
			if decision.FromAction(action) == decision.VerdictWarn {
				stages = append(stages, decision.Warn(transport, "a2a", blockreason.A2ABlocked, reason, f))
			} else {
				stages = append(stages, decision.Block(transport, "a2a", blockreason.A2ABlocked, reason, f))
			}
		}
		if normalize.ContainsTags(tv.Value) {
			textParts = append(textParts, normalize.DecodeTags(tv.Value))
		}
	}
	for _, k := range fields.Keys {
		if k != "" {
			textParts = append(textParts, k)
		}
	}

	combined := strings.Join(textParts, " \n")
	if combined != "" && sc != nil {
		var dlpOpts []scanner.TextDLPOption
		if direction == "response" {
			dlpOpts = append(dlpOpts, scanner.WithInbound())
		}
		dlpRes := sc.ScanTextForDLP(ctx, combined, dlpOpts...)
		if !dlpRes.Clean || dlpRes.InspectionIncomplete {
			stages = append(stages, decision.FromTextDLP(dlpRes, "a2a", "a2a:"+direction, transport, action))
		}
		respRes := sc.ScanResponse(ctx, combined)
		if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
			stages = append(stages, decision.FromResponseScan(respRes, action, "a2a:"+direction, transport))
		}
	}

	if len(stages) == 0 {
		return decision.Allow(transport, "a2a")
	}
	combinedDecision := decision.Combine(stages...)
	if combinedDecision.Layer == "" {
		combinedDecision.Layer = "a2a"
	}
	return combinedDecision
}

func hasImmutable(findings []finding.Finding) bool {
	for _, f := range findings {
		if f.Immutable {
			return true
		}
	}
	return false
}

// ValidateA2ABody checks size bounds before parsing A2A JSON.
func ValidateA2ABody(raw []byte, maxBytes int) error {
	if maxBytes <= 0 {
		maxBytes = 10 * 1024 * 1024
	}
	if len(raw) > maxBytes {
		return fmt.Errorf("A2A payload %d bytes exceeds limit %d", len(raw), maxBytes)
	}
	return jsonscan.ValidateKeys(raw, jsonscan.MaxNestingDepth)
}
