// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package containment implements Watchman's bounded, cross-transport runtime
// session and agent containment manager with automatic expiry, manual release,
// adaptive airlock escalation, and audit reporting.
//
// Containment enforces capability and network/tool execution restrictions across
// all Watchman mediation boundaries (HTTP, CONNECT, WebSocket, MCP stdio/HTTP/WS,
// A2A, and supervised subprocesses). Operating-system kernel isolation (where
// supported by the host) is handled separately by internal/process.
package containment

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

// Containment tiers ordered by severity.
const (
	TierNone = config.AirlockTierNone // "none"
	TierSoft = config.AirlockTierSoft // "soft"
	TierHard = config.AirlockTierHard // "hard"
)

// Scope constants identify whether containment targets a session or an agent identity.
const (
	ScopeSession = "session"
	ScopeAgent   = "agent"
)

// ErrCapacity indicates active containment entries reached MaxContained.
// Active containment is never silently evicted to make room for new entries.
var ErrCapacity = errors.New("containment: active containment capacity reached")

// ErrInvalidSessionRef indicates a malformed opaque session containment reference.
var ErrInvalidSessionRef = errors.New("containment: invalid session_ref format")

// ErrSessionRefNotFound indicates an unknown, released, or expired session containment reference.
var ErrSessionRefNotFound = errors.New("containment: session_ref not found or expired")

const (
	sessionRefPrefix    = "sref_"
	sessionRefRandBytes = 16
	sessionRefTotalLen  = len(sessionRefPrefix) + sessionRefRandBytes*2
)

// Record captures one active containment state with explicit expiration and attribution.
type Record struct {
	Scope      string    `json:"scope"`
	Target     string    `json:"target"`
	SessionRef string    `json:"session_ref,omitempty"`
	Tier       string    `json:"tier"`
	Reason     string    `json:"reason,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// CheckResult reports whether an operation is blocked by active containment.
type CheckResult struct {
	Blocked   bool
	Tier      string
	Scope     string
	Target    string
	Reason    string
	ExpiresAt time.Time
}

// Options configures a containment Manager.
type Options struct {
	ConnRegistry *killswitch.ConnRegistry
	Audit        *audit.Logger
	Evidence     decision.EvidenceRecorder
	Now          func() time.Time
}

// Manager governs runtime per-session and per-agent containment thread-safely.
type Manager struct {
	mu           sync.Mutex
	cfg          *config.Config
	sessions     map[string]Record
	sessionRefs  map[string]string // opaque session_ref -> raw session ID
	agents       map[string]Record
	denialDedup  map[string]map[string]struct{} // sessionID -> seen signal fingerprints
	conns        *killswitch.ConnRegistry
	audit        *audit.Logger
	evidence     decision.EvidenceRecorder
	now          func() time.Time
	prohibitList map[string]struct{}
}

// New constructs a Manager configured from cfg.
func New(cfg *config.Config, opts Options) *Manager {
	if cfg == nil {
		cfg = config.Defaults()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	m := &Manager{
		cfg:         cfg,
		sessions:    make(map[string]Record),
		sessionRefs: make(map[string]string),
		agents:      make(map[string]Record),
		denialDedup: make(map[string]map[string]struct{}),
		conns:       opts.ConnRegistry,
		audit:       opts.Audit,
		evidence:    opts.Evidence,
		now:         now,
	}
	m.rebuildProhibitedLocked(cfg)
	return m
}

func tierRank(t string) int {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TierSoft:
		return 1
	case TierHard:
		return 2
	default:
		return 0
	}
}

// UpdateConfig reloads containment settings atomically while preserving active state.
func (m *Manager) UpdateConfig(cfg *config.Config) {
	if m == nil || cfg == nil {
		return
	}
	m.mu.Lock()
	m.cfg = cfg
	m.rebuildProhibitedLocked(cfg)
	m.mu.Unlock()
}

func (m *Manager) rebuildProhibitedLocked(cfg *config.Config) {
	m.prohibitList = make(map[string]struct{}, len(cfg.Containment.ProhibitedActions))
	for _, a := range cfg.Containment.ProhibitedActions {
		if norm := strings.ToLower(strings.TrimSpace(a)); norm != "" {
			m.prohibitList[norm] = struct{}{}
		}
	}
}

// ContainSession places sessionID under the given containment tier ("soft" or "hard").
// If duration <= 0, the configured default containment duration is applied, clamped
// to max_duration_seconds. Escalating to hard containment also closes tracked active connections.
func (m *Manager) ContainSession(sessionID, tier, actor, reason string, duration time.Duration) (Record, error) {
	return m.applyContainment(ScopeSession, sessionID, tier, actor, reason, duration)
}

// ContainAgent places agentID under containment across all sessions and transports.
func (m *Manager) ContainAgent(agentID, tier, actor, reason string, duration time.Duration) (Record, error) {
	return m.applyContainment(ScopeAgent, agentID, tier, actor, reason, duration)
}

func (m *Manager) applyContainment(scope, target, tier, actor, reason string, duration time.Duration) (Record, error) {
	if m == nil {
		return Record{}, errors.New("containment: nil manager")
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return Record{}, errors.New("containment: target must not be empty")
	}
	normTier := strings.ToLower(strings.TrimSpace(tier))
	if normTier != TierSoft && normTier != TierHard {
		return Record{}, fmt.Errorf("containment: invalid tier %q (allowed: soft, hard)", tier)
	}

	now := m.now().UTC()
	m.mu.Lock()
	m.pruneExpiredLocked(now)

	maxCap := m.cfg.Containment.MaxContained
	if maxCap <= 0 {
		maxCap = 1000
	}
	targetMap := m.sessions
	if scope == ScopeAgent {
		targetMap = m.agents
	}
	if _, exists := targetMap[trimmed]; !exists && (len(m.sessions)+len(m.agents)) >= maxCap {
		m.mu.Unlock()
		return Record{}, ErrCapacity
	}

	dur := duration
	if dur <= 0 {
		if normTier == TierHard && m.cfg.Airlock.Timers.HardMinutes > 0 {
			dur = time.Duration(m.cfg.Airlock.Timers.HardMinutes) * time.Minute
		} else if m.cfg.Containment.DefaultDurationSeconds > 0 {
			dur = time.Duration(m.cfg.Containment.DefaultDurationSeconds) * time.Second
		} else {
			dur = 10 * time.Minute
		}
	}
	maxDur := time.Duration(m.cfg.Containment.MaxDurationSeconds) * time.Second
	if maxDur <= 0 {
		maxDur = 24 * time.Hour
	}
	if dur > maxDur {
		dur = maxDur
	}

	existing, hasExisting := targetMap[trimmed]
	if hasExisting && tierRank(existing.Tier) > tierRank(normTier) {
		// Never silently downgrade active hard containment to soft via automated/re-apply calls.
		normTier = existing.Tier
		if existing.ExpiresAt.After(now.Add(dur)) {
			dur = existing.ExpiresAt.Sub(now)
		}
	}

	var sessionRef string
	if scope == ScopeSession {
		if hasExisting && existing.SessionRef != "" {
			sessionRef = existing.SessionRef
		} else {
			var err error
			sessionRef, err = m.allocSessionRefLocked()
			if err != nil {
				m.mu.Unlock()
				return Record{}, err
			}
		}
	}

	rec := Record{
		Scope:      scope,
		Target:     trimmed,
		SessionRef: sessionRef,
		Tier:       normTier,
		Actor:      redact.SanitizeLogString(actor),
		Reason:     redact.SanitizeLogString(reason),
		CreatedAt:  now,
		ExpiresAt:  now.Add(dur),
	}
	targetMap[trimmed] = rec
	if scope == ScopeSession {
		m.sessionRefs[sessionRef] = trimmed
	}
	m.mu.Unlock()

	if normTier == TierHard && m.conns != nil {
		if scope == ScopeSession {
			m.conns.CloseMatching(false, trimmed, "")
		} else {
			m.conns.CloseMatching(false, "", trimmed)
		}
	}

	m.logLifecycle("containment_activate", rec, decision.VerdictContain)
	return rec, nil
}

// ReleaseSession manually lifts containment on sessionID. Independent per-agent
// containment continues to govern sessions belonging to that agent.
func (m *Manager) ReleaseSession(sessionID, actor, reason string) bool {
	return m.release(ScopeSession, sessionID, actor, reason)
}

// ReleaseAgent manually lifts containment on agentID.
func (m *Manager) ReleaseAgent(agentID, actor, reason string) bool {
	return m.release(ScopeAgent, agentID, actor, reason)
}

// ReleaseSessionByRef lifts active session containment identified by its opaque
// session_ref handle without requiring or exposing raw internal session IDs.
func (m *Manager) ReleaseSessionByRef(sessionRef, actor, reason string) (bool, error) {
	if m == nil {
		return false, errors.New("containment: nil manager")
	}
	ref := strings.TrimSpace(sessionRef)
	if !isValidSessionRef(ref) {
		return false, ErrInvalidSessionRef
	}
	now := m.now().UTC()
	m.mu.Lock()
	m.pruneExpiredLocked(now)
	rawID, ok := m.sessionRefs[ref]
	if !ok {
		m.mu.Unlock()
		return false, ErrSessionRefNotFound
	}
	delete(m.sessionRefs, ref)
	rec, exists := m.sessions[rawID]
	if exists {
		delete(m.sessions, rawID)
		delete(m.denialDedup, rawID)
	}
	m.mu.Unlock()
	if !exists {
		return false, ErrSessionRefNotFound
	}
	rec.Actor = redact.SanitizeLogString(actor)
	rec.Reason = redact.SanitizeLogString(reason)
	m.logLifecycle("containment_release", rec, decision.VerdictAllow)
	return true, nil
}

func (m *Manager) allocSessionRefLocked() (string, error) {
	for range 8 {
		var raw [sessionRefRandBytes]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", fmt.Errorf("containment: generate session_ref: %w", err)
		}
		ref := sessionRefPrefix + hex.EncodeToString(raw[:])
		if _, exists := m.sessionRefs[ref]; !exists {
			return ref, nil
		}
	}
	return "", errors.New("containment: failed to allocate unique session_ref")
}

func isValidSessionRef(ref string) bool {
	if len(ref) != sessionRefTotalLen || !strings.HasPrefix(ref, sessionRefPrefix) {
		return false
	}
	for i := len(sessionRefPrefix); i < len(ref); i++ {
		c := ref[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

func (m *Manager) release(scope, target, actor, reason string) bool {
	if m == nil {
		return false
	}
	trimmed := strings.TrimSpace(target)
	m.mu.Lock()
	targetMap := m.sessions
	if scope == ScopeAgent {
		targetMap = m.agents
	}
	rec, ok := targetMap[trimmed]
	if ok {
		delete(targetMap, trimmed)
		if scope == ScopeSession {
			delete(m.denialDedup, trimmed)
			if rec.SessionRef != "" {
				delete(m.sessionRefs, rec.SessionRef)
			}
		}
	}
	m.mu.Unlock()
	if ok {
		rec.Actor = redact.SanitizeLogString(actor)
		rec.Reason = redact.SanitizeLogString(reason)
		m.logLifecycle("containment_release", rec, decision.VerdictAllow)
	}
	return ok
}

// Check evaluates whether an operation for (sessionID, agentID) on transport/action
// is blocked under current non-expired containment rules.
func (m *Manager) Check(sessionID, agentID, transport, action, target string) CheckResult {
	if m == nil {
		return CheckResult{}
	}
	now := m.now().UTC()
	m.mu.Lock()
	m.pruneExpiredLocked(now)

	var best *Record
	if id := strings.TrimSpace(agentID); id != "" {
		if r, ok := m.agents[id]; ok {
			cp := r
			best = &cp
		}
	}
	if id := strings.TrimSpace(sessionID); id != "" {
		if r, ok := m.sessions[id]; ok {
			if best == nil || tierRank(r.Tier) > tierRank(best.Tier) {
				cp := r
				best = &cp
			}
		}
	}
	if best == nil {
		m.mu.Unlock()
		return CheckResult{}
	}
	blockHard := m.cfg.Containment.BlockAllOnHard == nil || *m.cfg.Containment.BlockAllOnHard
	blocked := m.isProhibitedLocked(best.Tier, blockHard, transport, action, target)
	m.mu.Unlock()

	if !blocked {
		return CheckResult{}
	}
	msg := best.Reason
	if msg == "" {
		msg = fmt.Sprintf("%s contained at tier %s", best.Scope, best.Tier)
	}
	return CheckResult{
		Blocked:   true,
		Tier:      best.Tier,
		Scope:     best.Scope,
		Target:    best.Target,
		Reason:    msg,
		ExpiresAt: best.ExpiresAt,
	}
}

func (m *Manager) isProhibitedLocked(tier string, blockHard bool, transport, action, target string) bool {
	if tier == TierHard {
		return blockHard
	}
	if tier != TierSoft {
		return false
	}
	act := strings.ToLower(strings.TrimSpace(action))
	tr := strings.ToLower(strings.TrimSpace(transport))

	// Allow safe lifecycle/control inspection unless custom rules forbid them.
	if len(m.prohibitList) > 0 {
		if _, match := m.prohibitList[act]; match {
			return true
		}
		if _, match := m.prohibitList[tr]; match {
			return true
		}
		if target != "" {
			if _, match := m.prohibitList[strings.ToLower(strings.TrimSpace(target))]; match {
				return true
			}
		}
		return false
	}

	// Default soft containment blocks active network egress, subprocess execution,
	// A2A calls, and MCP mutating/tool-calling/sampling operations across transports.
	switch act {
	case "initialize", "notifications/initialized", "ping", "tools/list", "resources/list", "prompts/list", "health":
		return false
	case "tools/call", "sampling/createMessage", "resources/subscribe", "subprocess", "exec":
		return true
	}
	switch tr {
	case "fetch", "forward", "connect", "websocket", "mcp_ws", "a2a":
		return true
	case "mcp_stdio", "mcp_http", "mcp_http_bridge", "mcp_http_sse":
		// Block tool calls, A2A methods, resource reads, and unknown methods on MCP under soft containment.
		return act != "initialize" && act != "notifications/initialized" && act != "ping" && act != "tools/list"
	default:
		return true
	}
}

// RecordBlockSignal feeds enforcement signals from sess into adaptive escalation and
// Airlock auto-containment when configured (`airlock.enabled` or `adaptive_enforcement.enabled`).
func (m *Manager) RecordBlockSignal(sess *session.State, agentID, fingerprint, severity, reason string) (contained bool, tier string) {
	if m == nil || sess == nil {
		return false, TierNone
	}
	now := m.now().UTC()

	m.mu.Lock()
	if fingerprint != "" {
		seen := m.denialDedup[sess.ID()]
		if seen == nil {
			if len(m.denialDedup) >= max(256, m.cfg.Containment.MaxContained) {
				// Bound dedup cache cleanly by resetting oldest map if saturated.
				clear(m.denialDedup)
			}
			seen = make(map[string]struct{})
			m.denialDedup[sess.ID()] = seen
		}
		if _, already := seen[fingerprint]; already {
			m.mu.Unlock()
			return false, TierNone
		}
		if len(seen) < 128 {
			seen[fingerprint] = struct{}{}
		}
	}
	airlockEnabled := m.cfg.Airlock.Enabled || m.cfg.Containment.Enabled
	adaptiveEnabled := m.cfg.AdaptiveEnforcement.Enabled
	onHigh := m.cfg.Airlock.Triggers.OnHigh
	onCrit := m.cfg.Airlock.Triggers.OnCritical
	softDur := time.Duration(m.cfg.Airlock.Timers.SoftMinutes) * time.Minute
	hardDur := time.Duration(m.cfg.Airlock.Timers.HardMinutes) * time.Minute
	m.mu.Unlock()

	if !airlockEnabled && !adaptiveEnabled {
		return false, TierNone
	}

	escalated, _, toLabel := sess.RecordSignal(session.SignalBlock, 3.0)
	targetTier := TierNone
	if airlockEnabled {
		if strings.EqualFold(severity, config.SeverityCritical) || toLabel == "critical" {
			targetTier = onCrit
		} else if escalated && toLabel == "high" {
			targetTier = onHigh
		}
	}
	if targetTier != TierSoft && targetTier != TierHard {
		return false, TierNone
	}

	dur := softDur
	if targetTier == TierHard {
		dur = hardDur
	}
	if dur <= 0 {
		dur = time.Duration(m.cfg.Containment.DefaultDurationSeconds) * time.Second
	}
	_ = now
	if _, err := m.ContainSession(sess.ID(), targetTier, "adaptive_airlock", reason, dur); err != nil {
		return false, TierNone
	}
	if agentID != "" && targetTier == TierHard {
		_, _ = m.ContainAgent(agentID, TierSoft, "adaptive_airlock", "escalated from critical session containment: "+reason, dur)
	}
	return true, targetTier
}

// List returns value copies of active, non-expired containment records.
// HTTP callers (enforce.AdminHandler) mask raw session targets and return
// opaque SessionRef handles instead.
func (m *Manager) List() []Record {
	if m == nil {
		return nil
	}
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(now)

	out := make([]Record, 0, len(m.sessions)+len(m.agents))
	for _, r := range m.agents {
		out = append(out, r)
	}
	for _, r := range m.sessions {
		out = append(out, r)
	}
	return out
}

func (m *Manager) pruneExpiredLocked(now time.Time) {
	for id, r := range m.sessions {
		if !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt) {
			delete(m.sessions, id)
			delete(m.denialDedup, id)
			if r.SessionRef != "" {
				delete(m.sessionRefs, r.SessionRef)
			}
			m.logLifecycleAsync("containment_expire", r)
		}
	}
	for id, r := range m.agents {
		if !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt) {
			delete(m.agents, id)
			m.logLifecycleAsync("containment_expire", r)
		}
	}
}

func (m *Manager) logLifecycle(eventType string, rec Record, verdict decision.Verdict) {
	if m == nil {
		return
	}
	var sessionID, agentID string
	if rec.Scope == ScopeSession {
		sessionID = rec.Target
	} else {
		agentID = rec.Target
	}
	msg := fmt.Sprintf("tier=%s %s", rec.Tier, rec.Reason)
	safeTarget := rec.Scope + ":" + redactTarget(rec.Scope, rec.Target)
	if m.audit != nil {
		m.audit.Log(audit.Event{
			Type:       eventType,
			Verdict:    verdict,
			Layer:      "containment",
			ReasonCode: blockreason.SessionContained,
			Target:     safeTarget,
			Method:     rec.Actor,
			SessionID:  sessionID,
			AgentID:    agentID,
			Message:    msg,
		})
	}
	if m.evidence != nil {
		dec := decision.Decision{
			Verdict:    verdict,
			Allowed:    verdict == decision.VerdictAllow || verdict == decision.VerdictWarn,
			Layer:      "containment",
			ReasonCode: blockreason.SessionContained,
			Summary:    msg,
			Transport:  "containment",
			SessionID:  sessionID,
			Metadata: map[string]string{
				decision.MetaAgentID:     agentID,
				decision.MetaContainment: rec.Tier,
			},
		}
		_ = m.evidence.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: eventType,
			Category:  "containment_lifecycle",
			Operation: eventType,
			Target:    safeTarget,
			Decision:  dec,
		})
	}
}

func (m *Manager) logLifecycleAsync(eventType string, rec Record) {
	if m == nil {
		return
	}
	var sessionID, agentID string
	if rec.Scope == ScopeSession {
		sessionID = rec.Target
	} else {
		agentID = rec.Target
	}
	msg := fmt.Sprintf("expired tier=%s", rec.Tier)
	safeTarget := rec.Scope + ":" + redactTarget(rec.Scope, rec.Target)
	if m.audit != nil {
		m.audit.Log(audit.Event{
			Type:       eventType,
			Verdict:    decision.VerdictAllow,
			Layer:      "containment",
			ReasonCode: blockreason.SessionContained,
			Target:     safeTarget,
			SessionID:  sessionID,
			AgentID:    agentID,
			Message:    msg,
		})
	}
	if m.evidence != nil {
		dec := decision.Decision{
			Verdict:    decision.VerdictAllow,
			Allowed:    true,
			Layer:      "containment",
			ReasonCode: blockreason.SessionContained,
			Summary:    msg,
			Transport:  "containment",
			SessionID:  sessionID,
			Metadata: map[string]string{
				decision.MetaAgentID:     agentID,
				decision.MetaContainment: rec.Tier,
			},
		}
		_ = m.evidence.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: eventType,
			Category:  "containment_lifecycle",
			Operation: eventType,
			Target:    safeTarget,
			Decision:  dec,
		})
	}
}

func redactTarget(scope, target string) string {
	if scope == ScopeSession {
		id := redact.SanitizeLogString(strings.TrimSpace(target))
		if id == "" {
			return ""
		}
		if len(id) > 10 {
			return id[:8] + "..."
		}
		return "sess:[REDACTED]"
	}
	return redact.SanitizeLogString(target)
}
