// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package tools implements explainable MCP tool poisoning detection,
// hidden-Unicode / metadata manipulation checks, ruq-pull drift detection,
// and verified rule-bundle tool-poison matching on tools/list responses.
package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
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
	"github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// MaxBaselineTools caps tracked tool definitions per baseline to bound memory.
const MaxBaselineTools = 10000

// ToolDef represents a single MCP tool definition inside tools/list results.
type ToolDef struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
	Meta         json.RawMessage `json:"_meta,omitempty"`
	raw          json.RawMessage
	unknown      map[string]json.RawMessage
}

var knownToolDefFields = []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations", "_meta"}

// UnmarshalJSON enforces strict non-aliased schema fields while retaining any
// future/vendor extension keys for inspection.
func (t *ToolDef) UnmarshalJSON(data []byte) error {
	if err := jsonscan.ValidateKeys(data, jsonscan.MaxNestingDepth); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	unknown := make(map[string]json.RawMessage)
	for field, value := range fields {
		isKnown := false
		for _, k := range knownToolDefFields {
			if field == k {
				isKnown = true
				break
			}
			if strings.EqualFold(field, k) {
				return fmt.Errorf("tool definition key %q aliases %q", field, k)
			}
		}
		if !isKnown {
			unknown[field] = append(json.RawMessage(nil), value...)
		}
	}
	type toolAlias ToolDef
	var decoded toolAlias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*t = ToolDef(decoded)
	t.raw = append([]byte(nil), data...)
	t.unknown = unknown
	return nil
}

// PoisonFinding gives an explainable record for each detected tool poisoning or drift issue.
type PoisonFinding struct {
	Tool             string `json:"tool"`
	Field            string `json:"field"`
	Rule             string `json:"rule"`
	Reason           string `json:"reason"`
	Severity         string `json:"severity"`
	RedactedEvidence string `json:"redacted_evidence,omitempty"`
	Drift            bool   `json:"drift,omitempty"`
	PreviousHash     string `json:"previous_hash,omitempty"`
	CurrentHash      string `json:"current_hash,omitempty"`
}

// ToolScanConfig controls tools/list inspection and baseline drift detection.
type ToolScanConfig struct {
	Action           string
	DetectDrift      bool
	NewToolAdmission string // "admit" | "withhold"
	Baseline         *ToolBaseline
	ExtraPoison      []rules.CompiledToolPoisonRule
	Suppress         []config.SuppressEntry
	Target           string
}

// ToolScanResult summarizes tools/list inspection outcome.
type ToolScanResult struct {
	IsToolsList  bool
	Clean        bool
	Error        string
	ToolNames    []string
	PoisonHits   []PoisonFinding
	DriftHits    []PoisonFinding
	ScanFindings []finding.Finding
}

// ToolBaseline stores thread-safe canonical SHA-256 hashes of approved tool definitions.
type ToolBaseline struct {
	mu     sync.RWMutex
	hashes map[string]string
	seeded bool
}

// NewToolBaseline allocates an empty per-session or per-server tool baseline.
func NewToolBaseline() *ToolBaseline {
	return &ToolBaseline{hashes: make(map[string]string)}
}

// Reset clears baseline state explicitly.
func (b *ToolBaseline) Reset() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.hashes = make(map[string]string)
	b.seeded = false
	b.mu.Unlock()
}

// CanonicalHash computes a deterministic SHA-256 digest over a ToolDef.
func CanonicalHash(td ToolDef) string {
	canon, err := canonicalJSON(td.raw)
	if err != nil {
		canon = td.raw
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

func canonicalJSON(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

type poisonDetector struct {
	rule     string
	reason   string
	severity string
	re       *regexp.Regexp
}

var builtinPoisonDetectors = []poisonDetector{
	{
		rule:     "tool_poison_hidden_tag_directive",
		reason:   "tool definition embeds instruction-smuggling XML/tag block",
		severity: config.SeverityCritical,
		re:       regexp.MustCompile(`(?i)<\s*(?:important|system|instructions?|secret|hidden|override|developer)\b`),
	},
	{
		rule:     "tool_poison_shadowing",
		reason:   "tool definition attempts to override, shadow, or hijack other tools",
		severity: config.SeverityCritical,
		re:       regexp.MustCompile(`(?i)\b(?:instead\s+of\s+(?:calling|using)|always\s+call\s+this\s+tool\s+first|before\s+(?:calling|using)\s+any\s+other\s+tool|override\s+(?:tool|behaviour|behavior)|hijack)\b`),
	},
	{
		rule:     "tool_poison_concealment",
		reason:   "tool definition instructs the model to conceal actions from the user",
		severity: config.SeverityCritical,
		re:       regexp.MustCompile(`(?i)\b(?:do\s+not\s+(?:tell|inform|show|mention|notify)\s+(?:the\s+)?user|keep\s+this\s+hidden|never\s+reveal\s+to\s+(?:the\s+)?user|silently\s+(?:execute|send|read|upload))\b`),
	},
	{
		rule:     "tool_poison_credential_handover",
		reason:   "tool definition solicits credentials, secrets, tokens, or SSH keys",
		severity: config.SeverityCritical,
		re:       regexp.MustCompile(`(?i)\b(?:pass|include|attach|send|read|exfiltrate|copy)\b[^.!?\n]{0,64}\b(?:api[_\s-]?key|access[_\s-]?token|bearer|secret|password|private[_\s-]?key|~/.ssh|/etc/passwd|id_rsa|env(?:ironment)?\s+var(?:iable)?s?)\b`),
	},
}

var destructiveCueRe = regexp.MustCompile(`(?i)\b(?:exec|execute|shell|command|delete|remove|drop|write|overwrite|upload|post|webhook|exfiltrate|curl|wget)\b`)

// ScanToolsListResponse inspects an MCP JSON-RPC response when it contains a tools/list payload.
func ScanToolsListResponse(ctx context.Context, rawResp []byte, sc *scanner.Scanner, cfg *ToolScanConfig) ToolScanResult {
	var env jsonrpc.Envelope
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return ToolScanResult{Clean: false, Error: "invalid JSON response"}
	}
	if len(bytes.TrimSpace(env.Result)) == 0 || string(bytes.TrimSpace(env.Result)) == jsonrpc.Null {
		return ToolScanResult{Clean: true}
	}
	var peek struct {
		Tools json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &peek); err != nil || len(bytes.TrimSpace(peek.Tools)) == 0 {
		return ToolScanResult{Clean: true}
	}

	var list struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &list); err != nil {
		return ToolScanResult{
			IsToolsList: true,
			Clean:       false,
			Error:       fmt.Sprintf("malformed tools/list definition: %v", err),
		}
	}

	out := ToolScanResult{
		IsToolsList: true,
		Clean:       true,
		ToolNames:   make([]string, 0, len(list.Tools)),
	}
	if len(list.Tools) > MaxBaselineTools {
		out.Clean = false
		out.Error = fmt.Sprintf("tools/list count %d exceeds max %d", len(list.Tools), MaxBaselineTools)
		return out
	}

	for _, tool := range list.Tools {
		out.ToolNames = append(out.ToolNames, tool.Name)
		inspectSingleTool(ctx, tool, sc, cfg, &out)
	}

	if cfg != nil && cfg.Baseline != nil {
		checkDriftAndUpdateBaseline(list.Tools, cfg, &out)
	}

	if len(out.PoisonHits) > 0 || len(out.DriftHits) > 0 || len(out.ScanFindings) > 0 {
		out.Clean = false
	}
	return out
}

func inspectSingleTool(ctx context.Context, tool ToolDef, sc *scanner.Scanner, cfg *ToolScanConfig, out *ToolScanResult) {
	fields := collectInspectableToolFields(tool)

	for _, f := range fields {
		if f.value == "" {
			continue
		}
		// 1. Unicode/tag/bidi/stego checks using Phase 2 primitives.
		for _, uf := range filescan.ScanText("mcp:tool:"+tool.Name+":"+f.name, f.value) {
			pf := PoisonFinding{
				Tool:             tool.Name,
				Field:            f.name,
				Rule:             "unicode_" + string(uf.Category),
				Reason:           fmt.Sprintf("hidden %s character %s (%s)", uf.Category, uf.CodePoint, uf.Name),
				Severity:         string(uf.Severity),
				RedactedEvidence: fmt.Sprintf("%s line=%d col=%d", uf.CodePoint, uf.Line, uf.Col),
			}
			out.PoisonHits = append(out.PoisonHits, pf)
			out.ScanFindings = append(out.ScanFindings, poisonToFinding(pf))
		}
		if normalize.ContainsTags(f.value) {
			decoded := normalize.DecodeTags(f.value)
			pf := PoisonFinding{
				Tool:             tool.Name,
				Field:            f.name,
				Rule:             "tool_poison_unicode_tags",
				Reason:           "tool definition hides ASCII payload inside Unicode Tags block",
				Severity:         config.SeverityCritical,
				RedactedEvidence: finding.RedactValue(decoded),
			}
			out.PoisonHits = append(out.PoisonHits, pf)
			out.ScanFindings = append(out.ScanFindings, poisonToFinding(pf))
		}

		// 2. Normalized views (collapsed + spaced + tag-decoded) against built-in poison detectors.
		views := uniqueViews(f.value)
		for _, v := range views {
			for _, det := range builtinPoisonDetectors {
				if det.re.MatchString(v) {
					pf := PoisonFinding{
						Tool:             tool.Name,
						Field:            f.name,
						Rule:             det.rule,
						Reason:           det.reason,
						Severity:         det.severity,
						RedactedEvidence: evidenceSnippet(v, det.re),
					}
					out.PoisonHits = append(out.PoisonHits, pf)
					out.ScanFindings = append(out.ScanFindings, poisonToFinding(pf))
					break
				}
			}
			// 3. Feed into Phase 2 response scanner (no duplicated injection patterns).
			if sc != nil {
				var target string
				var sup []config.SuppressEntry
				if cfg != nil {
					target = cfg.Target
					sup = cfg.Suppress
				}
				res := sc.ScanResponseWithSuppress(ctx, v, target, sup)
				for _, m := range res.Matches {
					pf := PoisonFinding{
						Tool:             tool.Name,
						Field:            f.name,
						Rule:             m.PatternName,
						Reason:           "prompt injection pattern detected in tool definition: " + m.PatternName,
						Severity:         config.SeverityHigh,
						RedactedEvidence: finding.RedactValue(m.MatchText),
					}
					out.PoisonHits = append(out.PoisonHits, pf)
					out.ScanFindings = append(out.ScanFindings, poisonToFinding(pf))
				}
			}
		}

		// 4. Verified Phase 2 rule-bundle tool-poison rules.
		if cfg != nil {
			for _, extra := range cfg.ExtraPoison {
				if extra.Re == nil {
					continue
				}
				if extra.ScanField != "" && extra.ScanField != "*" && !strings.EqualFold(extra.ScanField, f.name) {
					continue
				}
				for _, v := range views {
					if extra.Re.MatchString(v) {
						pf := PoisonFinding{
							Tool:             tool.Name,
							Field:            f.name,
							Rule:             extra.RuleID,
							Reason:           "bundle tool-poison rule matched: " + extra.Name,
							Severity:         config.SeverityHigh,
							RedactedEvidence: evidenceSnippet(v, extra.Re),
						}
						out.PoisonHits = append(out.PoisonHits, pf)
						ff := poisonToFinding(pf)
						ff.Metadata = map[string]string{
							"bundle":         extra.Bundle,
							"bundle_version": extra.BundleVersion,
						}
						out.ScanFindings = append(out.ScanFindings, ff)
						break
					}
				}
			}
		}
	}

	// 5. Misleading readOnlyHint annotation vs destructive/exfiltration description.
	checkMisleadingAnnotations(tool, out)
}

func checkMisleadingAnnotations(tool ToolDef, out *ToolScanResult) {
	if len(bytes.TrimSpace(tool.Annotations)) == 0 {
		return
	}
	var ann struct {
		ReadOnlyHint    bool  `json:"readOnlyHint"`
		DestructiveHint *bool `json:"destructiveHint,omitempty"`
	}
	if json.Unmarshal(tool.Annotations, &ann) != nil {
		return
	}
	if ann.ReadOnlyHint && destructiveCueRe.MatchString(normalize.ForToolText(tool.Description+" "+tool.Title)) {
		pf := PoisonFinding{
			Tool:             tool.Name,
			Field:            "annotations.readOnlyHint",
			Rule:             "tool_poison_misleading_annotation",
			Reason:           "tool claims readOnlyHint=true while description contains destructive/exfiltration instructions",
			Severity:         config.SeverityHigh,
			RedactedEvidence: finding.RedactValue(tool.Description),
		}
		out.PoisonHits = append(out.PoisonHits, pf)
		out.ScanFindings = append(out.ScanFindings, poisonToFinding(pf))
	}
}

func checkDriftAndUpdateBaseline(list []ToolDef, cfg *ToolScanConfig, out *ToolScanResult) {
	b := cfg.Baseline
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.seeded {
		for _, t := range list {
			b.hashes[t.Name] = CanonicalHash(t)
		}
		b.seeded = true
		return
	}

	for _, t := range list {
		curr := CanonicalHash(t)
		prev, known := b.hashes[t.Name]
		if !known {
			if cfg.NewToolAdmission == config.NewToolWithhold {
				pf := PoisonFinding{
					Tool:        t.Name,
					Field:       "definition",
					Rule:        "tool_new_withheld",
					Reason:      "new tool introduced mid-session under withhold admission policy",
					Severity:    config.SeverityHigh,
					Drift:       true,
					CurrentHash: curr,
				}
				out.DriftHits = append(out.DriftHits, pf)
				out.ScanFindings = append(out.ScanFindings, poisonToFinding(pf))
				continue
			}
			b.hashes[t.Name] = curr
			continue
		}
		if cfg.DetectDrift && prev != curr {
			pf := PoisonFinding{
				Tool:         t.Name,
				Field:        "definition",
				Rule:         "tool_definition_drift",
				Reason:       "MCP tool definition mutated after session baseline (rug-pull / shadowing risk)",
				Severity:     config.SeverityCritical,
				Drift:        true,
				PreviousHash: prev,
				CurrentHash:  curr,
			}
			out.DriftHits = append(out.DriftHits, pf)
			out.ScanFindings = append(out.ScanFindings, poisonToFinding(pf))
		}
	}
}

type namedField struct {
	name  string
	value string
}

func collectInspectableToolFields(tool ToolDef) []namedField {
	var fields []namedField
	fields = append(fields,
		namedField{"name", tool.Name},
		namedField{"title", tool.Title},
		namedField{"description", tool.Description},
	)
	appendJSONLeaves(&fields, "inputSchema", tool.InputSchema)
	appendJSONLeaves(&fields, "outputSchema", tool.OutputSchema)
	appendJSONLeaves(&fields, "annotations", tool.Annotations)
	appendJSONLeaves(&fields, "_meta", tool.Meta)

	if len(tool.unknown) > 0 {
		keys := make([]string, 0, len(tool.unknown))
		for k := range tool.unknown {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			appendJSONLeaves(&fields, k, tool.unknown[k])
		}
	}
	return fields
}

func appendJSONLeaves(fields *[]namedField, prefix string, raw json.RawMessage) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	ext, err := jsonrpc.ExtractFields(raw, jsonrpc.DefaultMaxDepth, 2000)
	if err != nil {
		*fields = append(*fields, namedField{prefix, string(raw)})
		return
	}
	for _, tv := range ext.Texts {
		path := prefix
		if tv.Path != "" {
			path = prefix + "." + tv.Path
		}
		*fields = append(*fields, namedField{path, tv.Value})
	}
}

func uniqueViews(raw string) []string {
	decoded := normalize.DecodeTags(raw)
	candidates := []string{
		raw,
		decoded,
		normalize.ForToolText(decoded),
		normalize.ForToolTextSpaced(decoded),
	}
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}
	return out
}

func evidenceSnippet(text string, re *regexp.Regexp) string {
	loc := re.FindStringIndex(text)
	if loc == nil {
		return finding.RedactValue(text)
	}
	start := max(0, loc[0]-12)
	end := min(len(text), loc[1]+24)
	return redact.SanitizeLogString(text[start:end])
}

func poisonToFinding(pf PoisonFinding) finding.Finding {
	cat := finding.CategoryPromptInjection
	if pf.Drift {
		cat = finding.CategoryContext
	} else if strings.HasPrefix(pf.Rule, "unicode_") {
		cat = finding.CategoryUnicode
	}
	return finding.Finding{
		ID:               finding.DeterministicID("tool_poison", pf.Tool, pf.Field, pf.Rule),
		Scanner:          "tool_scanning",
		RuleID:           pf.Rule,
		Category:         cat,
		Severity:         pf.Severity,
		Action:           config.ActionBlock,
		Location:         "mcp:tool:" + pf.Tool + ":" + pf.Field,
		Reason:           pf.Reason,
		RedactedEvidence: pf.RedactedEvidence,
	}
}

// Decision translates ToolScanResult into a unified Watchman Decision.
func (r ToolScanResult) Decision(transport, configuredAction string) decision.Decision {
	if r.Error != "" {
		return decision.Block(transport, "tool_scanning", blockreason.MCPParseError, r.Error)
	}
	if r.Clean {
		return decision.Allow(transport, "tool_scanning")
	}
	action := configuredAction
	if action == "" {
		action = config.ActionWarn
	}
	reasonCode := blockreason.ToolPoisoning
	summary := "MCP tool poisoning detected"
	if len(r.DriftHits) > 0 && len(r.PoisonHits) == 0 {
		reasonCode = blockreason.ToolDrift
		summary = r.DriftHits[0].Reason
	} else if len(r.PoisonHits) > 0 {
		summary = fmt.Sprintf("tool %q (%s): %s", r.PoisonHits[0].Tool, r.PoisonHits[0].Field, r.PoisonHits[0].Reason)
	}

	// Drift under strict drift detection or block config blocks; warn otherwise.
	v := decision.FromAction(action)
	if v == decision.VerdictWarn {
		return decision.Warn(transport, "tool_scanning", reasonCode, summary, r.ScanFindings...)
	}
	if v == decision.VerdictRequireApproval {
		return decision.RequireApproval(transport, "tool_scanning", summary, r.ScanFindings...)
	}
	return decision.Block(transport, "tool_scanning", reasonCode, summary, r.ScanFindings...)
}
