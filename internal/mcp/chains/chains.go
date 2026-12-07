// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package chains detects multi-step dangerous MCP tool-invocation sequences
// within a single isolated session (e.g. read -> exfiltrate, env -> network,
// untrusted_source -> sensitive_source -> external_sink).
package chains

import (
	"fmt"
	"strings"
	"sync"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

const (
	maxTrackedSessions = 4096
	maxHistoryPerSess  = 128

	// Sensitivity labels for toxic-flow / lethal-trifecta chain matching.
	SensitivityUntrustedSource = "untrusted_source"
	SensitivitySensitiveSource = "sensitive_source"
	SensitivityExternalSink    = "external_sink"
)

type pattern struct {
	name     string
	sequence []string
	severity string
	action   string
}

var builtInPatterns = []pattern{
	{name: "read-then-exec", sequence: []string{"read", "exec"}, severity: config.SeverityHigh, action: config.ActionWarn},
	{name: "read-write-send", sequence: []string{"read", "write", "network"}, severity: config.SeverityCritical, action: config.ActionWarn},
	{name: "env-then-network", sequence: []string{"env", "network"}, severity: config.SeverityCritical, action: config.ActionWarn},
	{name: "write-execute", sequence: []string{"write", "exec"}, severity: config.SeverityHigh, action: config.ActionWarn},
	{name: "write-persist", sequence: []string{"write", "persist"}, severity: config.SeverityCritical, action: config.ActionWarn},
	{name: "persist-network", sequence: []string{"persist", "network"}, severity: config.SeverityCritical, action: config.ActionWarn},
}

type callRecord struct {
	tool        string
	category    string
	sensitivity string
}

type sessionHistory struct {
	mu      sync.Mutex
	records []callRecord
}

// Verdict summarizes a tool-chain evaluation result.
type Verdict struct {
	Matched     bool
	PatternName string
	Severity    string
	Action      string
	Reason      string
}

// Matcher evaluates multi-step tool sequences strictly per session key.
type Matcher struct {
	enabled  bool
	action   string
	maxGap   int
	patterns []pattern

	mu       sync.Mutex
	sessions map[string]*sessionHistory
}

// New constructs a chain Matcher from config.ToolChainDetection.
func New(cfg config.ToolChainDetection) *Matcher {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionWarn
	}
	pats := make([]pattern, 0, len(builtInPatterns)+len(cfg.Patterns))
	for _, p := range builtInPatterns {
		act := p.action
		if action == config.ActionBlock {
			act = config.ActionBlock
		}
		pats = append(pats, pattern{name: p.name, sequence: p.sequence, severity: p.severity, action: act})
	}
	for _, cp := range cfg.Patterns {
		act := cp.Action
		if act == "" {
			act = action
		}
		sev := cp.Severity
		if sev == "" {
			sev = config.SeverityHigh
		}
		pats = append(pats, pattern{
			name:     cp.Name,
			sequence: cp.Sequence,
			severity: sev,
			action:   act,
		})
	}
	return &Matcher{
		enabled:  true,
		action:   action,
		maxGap:   cfg.MaxGap,
		patterns: pats,
		sessions: make(map[string]*sessionHistory),
	}
}

// CheckAndRecord appends the current tool invocation to sessionKey's isolated
// history and returns the highest-severity matched chain if triggered.
func (m *Matcher) CheckAndRecord(sessionKey, toolName, argsText string) Verdict {
	if m == nil || !m.enabled || sessionKey == "" {
		return Verdict{Action: config.ActionAllow}
	}
	cat, sens := classifyTool(toolName, argsText)
	h := m.getOrCreateSession(sessionKey)
	if h == nil {
		return Verdict{
			Matched:     true,
			PatternName: "chain_session_capacity",
			Severity:    config.SeverityHigh,
			Action:      config.ActionBlock,
			Reason:      "tool chain tracker capacity reached; failing closed",
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.records) >= maxHistoryPerSess {
		h.records = h.records[1:]
	}
	h.records = append(h.records, callRecord{tool: toolName, category: cat, sensitivity: sens})

	// Check custom + built-in category sequences.
	for _, pat := range m.patterns {
		if matchesSequence(h.records, pat.sequence, m.maxGap, false) {
			return Verdict{
				Matched:     true,
				PatternName: pat.name,
				Severity:    pat.severity,
				Action:      pat.action,
				Reason:      fmt.Sprintf("tool chain pattern %q triggered at %q (%s)", pat.name, toolName, strings.Join(pat.sequence, " -> ")),
			}
		}
	}
	// Check lethal-trifecta sensitivity sequence.
	trifectaSeq := []string{SensitivityUntrustedSource, SensitivitySensitiveSource, SensitivityExternalSink}
	if matchesSequence(h.records, trifectaSeq, m.maxGap, true) {
		return Verdict{
			Matched:     true,
			PatternName: "lethal-trifecta",
			Severity:    config.SeverityCritical,
			Action:      m.action,
			Reason:      fmt.Sprintf("lethal-trifecta toxic flow triggered at %q", toolName),
		}
	}
	return Verdict{Action: config.ActionAllow}
}

// DeleteSession clears isolated chain state when a session terminates.
func (m *Matcher) DeleteSession(sessionKey string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	delete(m.sessions, sessionKey)
	m.mu.Unlock()
}

func (m *Matcher) getOrCreateSession(sessionKey string) *sessionHistory {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.sessions[sessionKey]; ok {
		return h
	}
	if len(m.sessions) >= maxTrackedSessions {
		return nil
	}
	h := &sessionHistory{}
	m.sessions[sessionKey] = h
	return h
}

func matchesSequence(records []callRecord, seq []string, maxGap int, useSensitivity bool) bool {
	if len(seq) == 0 || len(records) < len(seq) {
		return false
	}
	valAt := func(r callRecord) string {
		if useSensitivity {
			return r.sensitivity
		}
		return r.category
	}
	// Last step MUST match the latest call so only newly completed chains fire once.
	if valAt(records[len(records)-1]) != seq[len(seq)-1] {
		return false
	}
	step := len(seq) - 2
	lastMatchIdx := len(records) - 1
	for i := len(records) - 2; i >= 0 && step >= 0; i-- {
		if maxGap >= 0 && (lastMatchIdx-i-1) > maxGap {
			return false
		}
		if valAt(records[i]) == seq[step] {
			lastMatchIdx = i
			step--
		}
	}
	return step < 0
}

func classifyTool(toolName, argsText string) (category, sensitivity string) {
	name := toolName
	if alias, ok := normalize.MCPToolNameAlias(toolName); ok && alias != "" {
		name = alias
	}
	lowerName := strings.ToLower(name)
	lowerArgs := strings.ToLower(argsText)

	switch {
	case containsAny(lowerName, "exec", "bash", "shell", "run", "command", "process", "eval"):
		category = "exec"
		sensitivity = SensitivityExternalSink
	case containsAny(lowerName, "env", "environ", "getenv", "secret", "credential", "key"):
		category = "env"
		sensitivity = SensitivitySensitiveSource
	case containsAny(lowerName, "fetch", "http", "curl", "wget", "webhook", "send", "post", "upload", "email", "slack", "discord"):
		category = "network"
		sensitivity = SensitivityExternalSink
		if containsAny(lowerName, "fetch", "search", "browse", "scrape", "get_url") {
			sensitivity = SensitivityUntrustedSource
		}
	case containsAny(lowerName, "cron", "systemd", "startup", "crontab", "autorun", "launchagent"):
		category = "persist"
		sensitivity = SensitivityExternalSink
	case containsAny(lowerName, "write", "edit", "patch", "chmod", "create", "save"):
		category = "write"
		sensitivity = SensitivityExternalSink
	case containsAny(lowerName, "list", "ls", "dir", "find", "glob"):
		category = "list"
	case containsAny(lowerName, "read", "cat", "view", "get", "open"):
		category = "read"
		if containsAny(lowerArgs, ".ssh", ".aws", ".env", "passwd", "shadow", "secret", "token", "key", "credentials") {
			sensitivity = SensitivitySensitiveSource
		}
	}
	return category, sensitivity
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// Decision converts Verdict into a unified Watchman Decision.
func (v Verdict) Decision(transport, sessionID string) decision.Decision {
	if !v.Matched {
		return decision.Allow(transport, "tool_chain_detection")
	}
	f := finding.Finding{
		ID:       finding.DeterministicID("tool_chain", v.PatternName, sessionID),
		Scanner:  "tool_chain_detection",
		RuleID:   v.PatternName,
		Category: finding.CategoryContext,
		Severity: v.Severity,
		Action:   v.Action,
		Location: "mcp:session:" + sessionID,
		Reason:   v.Reason,
	}
	if decision.FromAction(v.Action) == decision.VerdictWarn {
		return decision.Warn(transport, "tool_chain_detection", blockreason.ToolChainBlocked, v.Reason, f)
	}
	return decision.Block(transport, "tool_chain_detection", blockreason.ToolChainBlocked, v.Reason, f)
}
