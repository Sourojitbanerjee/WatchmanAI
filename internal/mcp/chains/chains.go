// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package chains detects multi-step dangerous MCP tool-invocation sequences
// within a single isolated session (e.g. read -> exfiltrate, env -> network,
// untrusted_source -> sensitive_source -> external_sink).
package chains

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

const (
	maxTrackedSessions = 4096
	maxHistoryPerSess  = 128
	maxTaintPerSess    = 256
	maxTaintTokensScan = 512
	defaultTaintTTL    = 900 * time.Second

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
	taint   map[string]time.Time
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
	taintTTL time.Duration
	salt     [32]byte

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
	ttl := defaultTaintTTL
	if cfg.TaintTTLSeconds > 0 {
		ttl = time.Duration(cfg.TaintTTLSeconds) * time.Second
	}
	m := &Matcher{
		enabled:  true,
		action:   action,
		maxGap:   cfg.MaxGap,
		patterns: pats,
		taintTTL: ttl,
		sessions: make(map[string]*sessionHistory),
	}
	_, _ = rand.Read(m.salt[:])
	return m
}

// RecordOutput records salted SHA-256 hashes of secret-like tokens returned by
// a tool or resource. Only hashes are retained, never plaintext secrets.
func (m *Matcher) RecordOutput(sessionKey, outputText string) {
	if m == nil || !m.enabled || sessionKey == "" || outputText == "" {
		return
	}
	h := m.getOrCreateSession(sessionKey)
	if h == nil {
		return
	}
	now := time.Now()
	tokens := taintCandidateTokens(outputText)
	if len(tokens) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.taint == nil {
		h.taint = make(map[string]time.Time)
	}
	for hash, exp := range h.taint {
		if now.After(exp) {
			delete(h.taint, hash)
		}
	}
	for _, tok := range tokens {
		if len(h.taint) >= maxTaintPerSess {
			break
		}
		h.taint[m.hashToken(tok)] = now.Add(m.taintTTL)
	}
}

// CheckTaint reports whether arguments to a network/execution/write tool
// contain a value previously returned in this session (hash match only).
func (m *Matcher) CheckTaint(sessionKey, toolName, argsText string) Verdict {
	if m == nil || !m.enabled || sessionKey == "" || argsText == "" {
		return Verdict{Action: config.ActionAllow}
	}
	cat, _ := classifyTool(toolName, argsText)
	switch cat {
	case "network", "exec", "persist", "write":
	default:
		return Verdict{Action: config.ActionAllow}
	}
	m.mu.Lock()
	h := m.sessions[sessionKey]
	m.mu.Unlock()
	if h == nil {
		return Verdict{Action: config.ActionAllow}
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.taint) == 0 {
		return Verdict{Action: config.ActionAllow}
	}
	for _, tok := range taintCandidateTokens(argsText) {
		exp, ok := h.taint[m.hashToken(tok)]
		if !ok {
			continue
		}
		if now.After(exp) {
			delete(h.taint, m.hashToken(tok))
			continue
		}
		return Verdict{
			Matched:     true,
			PatternName: "tainted-output-exfiltration",
			Severity:    config.SeverityCritical,
			Action:      m.action,
			Reason:      fmt.Sprintf("argument to %q contains a value previously returned by a tool in this session", toolName),
		}
	}
	return Verdict{Action: config.ActionAllow}
}

func (m *Matcher) hashToken(tok string) string {
	h := sha256.New()
	h.Write(m.salt[:])
	h.Write([]byte(tok))
	return hex.EncodeToString(h.Sum(nil))
}

const (
	minTaintTokenLen = 16
	maxTaintTokenLen = 512
)

// isTaintDelimiter reports ASCII token separators and Unicode whitespace or
// control runes. Malformed UTF-8 bytes decode to RuneError and stay inside the
// token, which isTaintCandidate then rejects as non-ASCII.
func isTaintDelimiter(r rune) bool {
	if r < utf8.RuneSelf {
		if r < 0x20 || r == 0x7f {
			return true
		}
		switch r {
		case ' ', '=', ',', ':', ';', '"', '\'', '`', '{', '}', '[', ']', '(', ')', '<', '>', '|', '\\', '/', '&', '?', '#':
			return true
		default:
			return false
		}
	}
	return unicode.IsSpace(r) || unicode.IsControl(r)
}

func taintCandidateTokens(text string) []string {
	var seen map[string]struct{}
	var out []string
	start := -1
	flush := func(end int) bool {
		if start < 0 {
			return true
		}
		tok := text[start:end]
		start = -1
		if !isTaintCandidate(tok) {
			return true
		}
		if seen == nil {
			seen = make(map[string]struct{}, 8)
		}
		if _, ok := seen[tok]; ok {
			return true
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
		return len(out) < maxTaintTokensScan
	}
	for i := 0; i < len(text); {
		r, size := rune(text[i]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRuneInString(text[i:])
		}
		if isTaintDelimiter(r) {
			if !flush(i) {
				return out
			}
			start = -1
			i += size
			continue
		}
		if start < 0 {
			start = i
		}
		i += size
	}
	flush(len(text))
	return out
}

func isTaintCandidate(tok string) bool {
	if len(tok) < minTaintTokenLen || len(tok) > maxTaintTokenLen {
		return false
	}
	var hasLetter, hasDigit, hasUpper, hasLower bool
	for i := range len(tok) {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasLetter, hasUpper = true, true
		case c >= 'a' && c <= 'z':
			hasLetter, hasLower = true, true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '-' || c == '_' || c == '.' || c == '+' || c == '=':
		default:
			return false
		}
	}
	return hasLetter && hasDigit && (hasUpper || hasLower)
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
	h := &sessionHistory{taint: make(map[string]time.Time)}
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
