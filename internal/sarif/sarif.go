// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package sarif emits OASIS SARIF 2.1.0 reports for GitHub Code Scanning and
// static-analysis consumers without external dependencies or secret leakage.
package sarif

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
)

// SchemaURI is the canonical OASIS SARIF 2.1.0 JSON schema URL.
const SchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

// Log is a top-level SARIF 2.1.0 document.
type Log struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []Run  `json:"runs"`
}

// Run captures one tool invocation and its normalized results.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool identifies the producing Watchman scanner.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver describes the tool name, version, URI, and rule catalog.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule documents one finding category emitted by a Watchman scan.
type Rule struct {
	ID               string  `json:"id"`
	ShortDescription Message `json:"shortDescription"`
}

// Result is one SARIF finding location and redacted description.
type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations,omitempty"`
}

// Message wraps text fields per SARIF 2.1.0.
type Message struct {
	Text string `json:"text"`
}

// Location maps a finding to a repository-relative physical file line/column.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation identifies file URI and 1-based start line/column.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation identifies a relative POSIX-slash file path.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region carries 1-based line and optional column bounds.
type Region struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// FindingInput is the neutral finding shape converted into SARIF 2.1.0.
type FindingInput struct {
	RuleID   string
	RuleDesc string
	Level    string // "error" | "warning" | "note"
	Message  string
	Path     string
	Line     int
	Column   int
}

// Build constructs a SARIF 2.1.0 Log for Watchman findings.
func Build(toolName, version string, findings []FindingInput) Log {
	if strings.TrimSpace(toolName) == "" {
		toolName = "Watchman"
	}
	seenRules := make(map[string]struct{}, len(findings))
	rules := make([]Rule, 0)
	results := make([]Result, 0, len(findings))

	for _, f := range findings {
		rid := strings.TrimSpace(f.RuleID)
		if rid == "" {
			rid = "watchman-finding"
		}
		if _, ok := seenRules[rid]; !ok {
			seenRules[rid] = struct{}{}
			desc := strings.TrimSpace(f.RuleDesc)
			if desc == "" {
				desc = rid
			}
			rules = append(rules, Rule{
				ID:               rid,
				ShortDescription: Message{Text: desc},
			})
		}
		res := Result{
			RuleID:  rid,
			Level:   normalizeLevel(f.Level),
			Message: Message{Text: f.Message},
		}
		if p := sanitizeURI(f.Path); p != "" {
			line := f.Line
			if line <= 0 {
				line = 1
			}
			reg := &Region{StartLine: line}
			if f.Column > 0 {
				reg.StartColumn = f.Column
			}
			res.Locations = []Location{{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: p},
					Region:           reg,
				},
			}}
		}
		results = append(results, res)
	}

	return Log{
		Version: "2.1.0",
		Schema:  SchemaURI,
		Runs: []Run{{
			Tool: Tool{
				Driver: Driver{
					Name:           toolName,
					Version:        version,
					InformationURI: "https://github.com/Sourojitbanerjee/WatchmanAI",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}

// MarshalIndent encodes l as formatted UTF-8 JSON without HTML escaping.
func (l Log) MarshalIndent() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(l); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MapSeverity maps Watchman severity strings to SARIF 2.1.0 levels.
func MapSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high":
		return "error"
	case "medium", "warn", "warning":
		return "warning"
	default:
		return "note"
	}
}

func normalizeLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error", "warning", "note":
		return strings.ToLower(strings.TrimSpace(level))
	default:
		return MapSeverity(level)
	}
}

func sanitizeURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	slash := filepath.ToSlash(filepath.Clean(trimmed))
	slash = strings.TrimPrefix(slash, "./")
	return slash
}
