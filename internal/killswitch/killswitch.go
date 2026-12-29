// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package killswitch implements Watchman's multi-scope emergency kill switch
// across global (config, authenticated API, SIGUSR1 signal, sentinel file),
// per-agent, and per-session scopes, plus active connection teardown.
package killswitch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

const defaultMaxScopedKills = 4096

// ErrCapacity indicates bounded per-agent or per-session kill-switch tables are full.
// Active kill switches are never silently evicted.
var ErrCapacity = errors.New("killswitch: scoped kill-switch capacity reached")

// Source constants identifying which trigger activated a kill switch.
const (
	SourceConfig   = "config"
	SourceAPI      = "api"
	SourceSignal   = "signal"
	SourceSentinel = "sentinel"
	SourceAgent    = "agent"
	SourceSession  = "session"
)

// ScopedKill records a per-agent or per-session kill switch activation.
type ScopedKill struct {
	Target      string    `json:"target"`
	Scope       string    `json:"scope"` // "agent" or "session"
	Actor       string    `json:"actor,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	ActivatedAt time.Time `json:"activated_at"`
}

// Decision describes a kill-switch evaluation outcome.
type Decision struct {
	Active         bool
	Source         string
	Scope          string
	Target         string
	Message        string
	IsNotification bool
}

// runtimeCfg holds immutable config-derived state swapped atomically on reload.
type runtimeCfg struct {
	cfgEnabled     bool
	sentinelFile   string
	message        string
	healthExempt   bool
	metricsExempt  bool
	apiExempt      bool
	closeExisting  bool
	apiToken       string
	allowlistCIDRs []*net.IPNet
}

// Controller manages global, per-agent, and per-session kill switches fail-closed.
type Controller struct {
	mu                 sync.RWMutex
	deferredInFlight   atomic.Int64
	deferredGeneration atomic.Uint64
	sentinelObserved   atomic.Bool
	pendingSentinel    atomic.Bool

	cfg          atomic.Pointer[runtimeCfg]
	pending      atomic.Pointer[runtimeCfg]
	apiActive    atomic.Bool
	apiReason    atomic.Value
	sigActive    atomic.Bool
	separatePort atomic.Bool

	maxScoped    int
	agentKills   map[string]ScopedKill
	sessionKills map[string]ScopedKill

	conns    *ConnRegistry
	audit    *audit.Logger
	evidence decision.EvidenceRecorder
	now      func() time.Time
}

// Options customizes Controller initialization.
type Options struct {
	ConnRegistry   *ConnRegistry
	Audit          *audit.Logger
	Evidence       decision.EvidenceRecorder
	MaxScopedKills int
	Now            func() time.Time
}

// New constructs a kill-switch Controller from cfg.
func New(cfg *config.Config, opts Options) *Controller {
	if cfg == nil {
		cfg = config.Defaults()
	}
	maxScoped := opts.MaxScopedKills
	if maxScoped <= 0 {
		maxScoped = defaultMaxScopedKills
	}
	conns := opts.ConnRegistry
	if conns == nil {
		conns = NewConnRegistry()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	c := &Controller{
		maxScoped:    maxScoped,
		agentKills:   make(map[string]ScopedKill),
		sessionKills: make(map[string]ScopedKill),
		conns:        conns,
		audit:        opts.Audit,
		evidence:     opts.Evidence,
		now:          now,
	}
	rt := buildRuntime(cfg)
	c.cfg.Store(rt)
	if rt.cfgEnabled && (c.audit != nil || c.evidence != nil) {
		c.logEvent("killswitch_activate", "global", "config", "config", rt.message, decision.VerdictKillSwitch)
	}
	return c
}

func buildRuntime(cfg *config.Config) *runtimeCfg {
	if cfg == nil {
		cfg = config.Defaults()
	}
	msg := strings.TrimSpace(cfg.KillSwitch.Message)
	if msg == "" {
		msg = "operation blocked by Watchman kill switch"
	}
	rt := &runtimeCfg{
		cfgEnabled:    cfg.KillSwitch.Enabled,
		sentinelFile:  cfg.KillSwitch.SentinelFile,
		message:       redact.SanitizeLogString(msg),
		healthExempt:  cfg.KillSwitch.HealthExempt == nil || *cfg.KillSwitch.HealthExempt,
		metricsExempt: cfg.KillSwitch.MetricsExempt == nil || *cfg.KillSwitch.MetricsExempt,
		apiExempt:     cfg.KillSwitch.APIExempt == nil || *cfg.KillSwitch.APIExempt,
		closeExisting: cfg.KillSwitch.CloseExisting == nil || *cfg.KillSwitch.CloseExisting,
		apiToken:      cfg.KillSwitchAPIToken(),
	}
	for _, rawCIDR := range cfg.KillSwitch.AllowlistCIDRs {
		if _, netCIDR, err := net.ParseCIDR(rawCIDR); err == nil {
			rt.allowlistCIDRs = append(rt.allowlistCIDRs, netCIDR)
		}
	}
	return rt
}

// ConnRegistry returns the associated active-connection registry.
func (c *Controller) ConnRegistry() *ConnRegistry {
	if c == nil {
		return nil
	}
	return c.conns
}

// SetSeparateAPIPort records whether the admin API is served on a dedicated listener.
// When true, main proxy listeners do not exempt /api/v1/* endpoints from kill switch checks.
func (c *Controller) SetSeparateAPIPort(sep bool) {
	if c != nil {
		c.separatePort.Store(sep)
	}
}

// Reload swaps config-derived fields atomically while preserving active API,
// signal, per-agent, and per-session kill switches.
func (c *Controller) Reload(cfg *config.Config) {
	if c == nil || cfg == nil {
		return
	}
	c.mu.Lock()
	c.observeSentinelLocked(c.cfg.Load().sentinelFile)
	rt := buildRuntime(cfg)
	c.cfg.Store(rt)
	c.pending.Store(nil)
	c.pendingSentinel.Store(false)
	d := c.computeGlobalLocked(rt)
	if d.Active {
		c.deferredGeneration.Add(1)
	}
	closeExisting := rt.closeExisting && d.Active
	c.mu.Unlock()

	if closeExisting {
		c.conns.CloseMatching(true, "", "")
	}
}

// PrepareReload begins honoring both current and candidate config kill-switch
// sources atomically so config swaps never expose an unguarded gap.
func (c *Controller) PrepareReload(cfg *config.Config) {
	if c == nil || cfg == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pendingSentinel.Store(false)
	rt := buildRuntime(cfg)
	c.pending.Store(rt)
	if rt.cfgEnabled || c.observeSentinelWithLocked(rt.sentinelFile, &c.pendingSentinel) {
		c.deferredGeneration.Add(1)
	}
}

// AbortReload clears a pending reload candidate.
func (c *Controller) AbortReload() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending.Store(nil)
	c.pendingSentinel.Store(false)
}

// SetAPI toggles the global API kill switch with actor and reason audit attribution.
func (c *Controller) SetAPI(active bool, actor, reason string) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	prev := c.apiActive.Load()
	c.apiActive.Store(active)
	if active {
		c.apiReason.Store(redact.SanitizeLogString(reason))
		c.deferredGeneration.Add(1)
	} else {
		c.apiReason.Store("")
	}
	rt := c.cfg.Load()
	closeExisting := active && rt.closeExisting
	c.mu.Unlock()

	closed := 0
	if closeExisting {
		closed = c.conns.CloseMatching(true, "", "")
	}
	if active || prev {
		ev := "killswitch_deactivate"
		verdict := decision.VerdictAllow
		if active {
			ev = "killswitch_activate"
			verdict = decision.VerdictKillSwitch
		}
		c.logEvent(ev, "global", SourceAPI, actor, reason, verdict)
	}
	return closed
}

// ToggleSignal flips the SIGUSR1 activation source and returns the new state.
func (c *Controller) ToggleSignal() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	var next bool
	for {
		cur := c.sigActive.Load()
		if c.sigActive.CompareAndSwap(cur, !cur) {
			next = !cur
			break
		}
	}
	if next {
		c.deferredGeneration.Add(1)
	}
	rt := c.cfg.Load()
	closeExisting := next && rt.closeExisting
	c.mu.Unlock()

	if closeExisting {
		c.conns.CloseMatching(true, "", "")
	}
	ev := "killswitch_deactivate"
	verdict := decision.VerdictAllow
	if next {
		ev = "killswitch_activate"
		verdict = decision.VerdictKillSwitch
	}
	c.logEvent(ev, "global", SourceSignal, "SIGUSR1", "signal toggle", verdict)
	return next
}

// KillAgent activates a persistent kill switch for agentID across all sessions and transports.
func (c *Controller) KillAgent(agentID, actor, reason string) (int, error) {
	if c == nil {
		return 0, errors.New("killswitch: nil controller")
	}
	id := strings.TrimSpace(agentID)
	if id == "" {
		return 0, errors.New("killswitch: agent ID must not be empty")
	}
	c.mu.Lock()
	if _, exists := c.agentKills[id]; !exists && len(c.agentKills) >= c.maxScoped {
		c.mu.Unlock()
		return 0, ErrCapacity
	}
	c.agentKills[id] = ScopedKill{
		Target:      id,
		Scope:       SourceAgent,
		Actor:       redact.SanitizeLogString(actor),
		Reason:      redact.SanitizeLogString(reason),
		ActivatedAt: c.now().UTC(),
	}
	c.deferredGeneration.Add(1)
	rt := c.cfg.Load()
	closeExisting := rt.closeExisting
	c.mu.Unlock()

	closed := 0
	if closeExisting {
		closed = c.conns.CloseMatching(false, "", id)
	}
	c.logEvent("killswitch_activate", SourceAgent, id, actor, reason, decision.VerdictKillSwitch)
	return closed, nil
}

// ReleaseAgent clears an active per-agent kill switch. It does not alter global
// or independent per-session kill switches.
func (c *Controller) ReleaseAgent(agentID, actor, reason string) bool {
	if c == nil {
		return false
	}
	id := strings.TrimSpace(agentID)
	c.mu.Lock()
	_, existed := c.agentKills[id]
	if existed {
		delete(c.agentKills, id)
	}
	c.mu.Unlock()
	if existed {
		c.logEvent("killswitch_deactivate", SourceAgent, id, actor, reason, decision.VerdictAllow)
	}
	return existed
}

// KillSession activates a kill switch for sessionID across all transports.
func (c *Controller) KillSession(sessionID, actor, reason string) (int, error) {
	if c == nil {
		return 0, errors.New("killswitch: nil controller")
	}
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return 0, errors.New("killswitch: session ID must not be empty")
	}
	c.mu.Lock()
	if _, exists := c.sessionKills[id]; !exists && len(c.sessionKills) >= c.maxScoped {
		c.mu.Unlock()
		return 0, ErrCapacity
	}
	c.sessionKills[id] = ScopedKill{
		Target:      id,
		Scope:       SourceSession,
		Actor:       redact.SanitizeLogString(actor),
		Reason:      redact.SanitizeLogString(reason),
		ActivatedAt: c.now().UTC(),
	}
	c.deferredGeneration.Add(1)
	rt := c.cfg.Load()
	closeExisting := rt.closeExisting
	c.mu.Unlock()

	closed := 0
	if closeExisting {
		closed = c.conns.CloseMatching(false, id, "")
	}
	c.logEvent("killswitch_activate", SourceSession, id, actor, reason, decision.VerdictKillSwitch)
	return closed, nil
}

// ReleaseSession clears an active per-session kill switch.
func (c *Controller) ReleaseSession(sessionID, actor, reason string) bool {
	if c == nil {
		return false
	}
	id := strings.TrimSpace(sessionID)
	c.mu.Lock()
	_, existed := c.sessionKills[id]
	if existed {
		delete(c.sessionKills, id)
	}
	c.mu.Unlock()
	if existed {
		c.logEvent("killswitch_deactivate", SourceSession, id, actor, reason, decision.VerdictAllow)
	}
	return existed
}

// Evaluate checks global, agent, and session kill-switch state in deterministic precedence.
func (c *Controller) Evaluate(sessionID, agentID string) Decision {
	if c == nil {
		return Decision{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	rt := c.cfg.Load()
	if d := c.computeGlobalLocked(rt); d.Active {
		return d
	}
	if id := strings.TrimSpace(agentID); id != "" {
		if k, ok := c.agentKills[id]; ok {
			msg := k.Reason
			if msg == "" {
				msg = "agent blocked by Watchman kill switch"
			}
			return Decision{
				Active:  true,
				Source:  SourceAgent,
				Scope:   SourceAgent,
				Target:  id,
				Message: msg,
			}
		}
	}
	if id := strings.TrimSpace(sessionID); id != "" {
		if k, ok := c.sessionKills[id]; ok {
			msg := k.Reason
			if msg == "" {
				msg = "session blocked by Watchman kill switch"
			}
			return Decision{
				Active:  true,
				Source:  SourceSession,
				Scope:   SourceSession,
				Target:  id,
				Message: msg,
			}
		}
	}
	return Decision{}
}

// IsActive reports whether any global kill-switch source is engaged.
func (c *Controller) IsActive() bool {
	return c.Evaluate("", "").Active
}

func isProxiedRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Method == http.MethodConnect {
		return true
	}
	return r.URL != nil && r.URL.IsAbs() && r.URL.Host != ""
}

// IsActiveHTTP checks whether a kill switch blocks an incoming HTTP request,
// enforcing strict separation between Watchman's own control routes and proxied
// destination URLs so proxied http://host/healthz traffic never takes an exemption.
func (c *Controller) IsActiveHTTP(r *http.Request, sessionID, agentID string) Decision {
	if c == nil || r == nil {
		return Decision{}
	}
	c.mu.RLock()
	rt := c.cfg.Load()
	c.mu.RUnlock()

	if isProxiedRequest(r) {
		// Scoped agent/session kills are NEVER exempted by emergency client CIDR allowlists.
		if scoped := c.evaluateScopedOnly(sessionID, agentID); scoped.Active {
			return scoped
		}
		if c.clientIPAllowlisted(rt, r.RemoteAddr) {
			return Decision{}
		}
		return c.Evaluate("", "")
	}

	escPath := r.URL.EscapedPath()
	if rt.healthExempt && (escPath == "/health" || escPath == "/healthz") {
		return Decision{}
	}
	if rt.metricsExempt && escPath == "/metrics" {
		return Decision{}
	}
	if rt.apiExempt && !c.separatePort.Load() && isAdminControlPath(escPath) {
		return Decision{}
	}

	if scoped := c.evaluateScopedOnly(sessionID, agentID); scoped.Active {
		return scoped
	}
	if c.clientIPAllowlisted(rt, r.RemoteAddr) {
		return Decision{}
	}
	return c.Evaluate("", "")
}

// IsActiveForIP evaluates client-IP exemptions plus scoped agent/session kills
// (used inside intercepted CONNECT tunnels where request paths belong to upstreams).
func (c *Controller) IsActiveForIP(clientIP, sessionID, agentID string) Decision {
	if c == nil {
		return Decision{}
	}
	if scoped := c.evaluateScopedOnly(sessionID, agentID); scoped.Active {
		return scoped
	}
	c.mu.RLock()
	rt := c.cfg.Load()
	c.mu.RUnlock()
	if c.clientIPAllowlisted(rt, clientIP) {
		return Decision{}
	}
	return c.Evaluate("", "")
}

// IsActiveMCP evaluates global, agent, and session kill-switch state for MCP traffic
// without endpoint or IP exemptions, marking JSON-RPC notifications accurately.
func (c *Controller) IsActiveMCP(msg []byte, sessionID, agentID string) Decision {
	d := c.Evaluate(sessionID, agentID)
	if d.Active {
		d.IsNotification = !hasJSONRPCID(msg)
	}
	return d
}

// ClaimDeferredSendAt ensures held operations cannot bypass a kill switch engaged
// after the request was initially inspected or held.
func (c *Controller) ClaimDeferredSendAt(generation uint64, sessionID, agentID string) (release func(), ok bool) {
	if c == nil {
		return func() {}, true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation != c.deferredGeneration.Load() {
		return nil, false
	}
	rt := c.cfg.Load()
	if c.computeGlobalLocked(rt).Active || c.hasScopedLocked(sessionID, agentID) {
		return nil, false
	}
	c.deferredInFlight.Add(1)
	return func() { c.deferredInFlight.Add(-1) }, true
}

// DeferredGeneration returns the monotonic kill-switch epoch counter.
func (c *Controller) DeferredGeneration() uint64 {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.observeSentinelLocked(c.cfg.Load().sentinelFile)
	return c.deferredGeneration.Load()
}

// DeferredInFlight returns active held sends.
func (c *Controller) DeferredInFlight() int64 {
	if c == nil {
		return 0
	}
	return c.deferredInFlight.Load()
}

// StatusSnapshot returns a safe, secret-free snapshot of global and scoped kill switches.
type StatusSnapshot struct {
	GlobalActive bool            `json:"global_active"`
	Sources      map[string]bool `json:"sources"`
	Agents       []ScopedKill    `json:"agents,omitempty"`
	Sessions     []ScopedKill    `json:"sessions,omitempty"`
	Message      string          `json:"message,omitempty"`
}

// Status returns a snapshot of all kill-switch sources without exposing credentials.
func (c *Controller) Status() StatusSnapshot {
	if c == nil {
		return StatusSnapshot{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	rt := c.cfg.Load()
	sources := map[string]bool{
		SourceConfig:   rt.cfgEnabled,
		SourceAPI:      c.apiActive.Load(),
		SourceSignal:   c.sigActive.Load(),
		SourceSentinel: c.observeSentinelLocked(rt.sentinelFile),
	}
	agents := make([]ScopedKill, 0, len(c.agentKills))
	for _, k := range c.agentKills {
		agents = append(agents, k)
	}
	sessions := make([]ScopedKill, 0, len(c.sessionKills))
	for _, k := range c.sessionKills {
		k.Target = maskTargetForStatus(k.Target)
		sessions = append(sessions, k)
	}
	gd := c.computeGlobalLocked(rt)
	return StatusSnapshot{
		GlobalActive: gd.Active,
		Sources:      sources,
		Agents:       agents,
		Sessions:     sessions,
		Message:      gd.Message,
	}
}

// APIToken returns the configured runtime kill-switch bearer token (empty if unconfigured).
func (c *Controller) APIToken() string {
	if c == nil {
		return ""
	}
	rt := c.cfg.Load()
	if rt == nil {
		return ""
	}
	return rt.apiToken
}

func (c *Controller) evaluateScopedOnly(sessionID, agentID string) Decision {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if id := strings.TrimSpace(agentID); id != "" {
		if k, ok := c.agentKills[id]; ok {
			msg := k.Reason
			if msg == "" {
				msg = "agent blocked by Watchman kill switch"
			}
			return Decision{Active: true, Source: SourceAgent, Scope: SourceAgent, Target: id, Message: msg}
		}
	}
	if id := strings.TrimSpace(sessionID); id != "" {
		if k, ok := c.sessionKills[id]; ok {
			msg := k.Reason
			if msg == "" {
				msg = "session blocked by Watchman kill switch"
			}
			return Decision{Active: true, Source: SourceSession, Scope: SourceSession, Target: id, Message: msg}
		}
	}
	return Decision{}
}

func (c *Controller) hasScopedLocked(sessionID, agentID string) bool {
	if id := strings.TrimSpace(agentID); id != "" {
		if _, ok := c.agentKills[id]; ok {
			return true
		}
	}
	if id := strings.TrimSpace(sessionID); id != "" {
		if _, ok := c.sessionKills[id]; ok {
			return true
		}
	}
	return false
}

func (c *Controller) computeGlobalLocked(rt *runtimeCfg) Decision {
	if rt == nil {
		return Decision{}
	}
	if rt.cfgEnabled {
		return Decision{Active: true, Source: SourceConfig, Scope: "global", Message: rt.message}
	}
	if c.apiActive.Load() {
		msg, _ := c.apiReason.Load().(string)
		if msg == "" {
			msg = rt.message
		}
		return Decision{Active: true, Source: SourceAPI, Scope: "global", Message: msg}
	}
	if c.sigActive.Load() {
		return Decision{Active: true, Source: SourceSignal, Scope: "global", Message: rt.message}
	}
	if c.observeSentinelLocked(rt.sentinelFile) {
		return Decision{Active: true, Source: SourceSentinel, Scope: "global", Message: rt.message}
	}
	if p := c.pending.Load(); p != nil {
		if p.cfgEnabled {
			return Decision{Active: true, Source: SourceConfig, Scope: "global", Message: p.message}
		}
		if c.observeSentinelWithLocked(p.sentinelFile, &c.pendingSentinel) {
			return Decision{Active: true, Source: SourceSentinel, Scope: "global", Message: p.message}
		}
	}
	return Decision{}
}

func (c *Controller) observeSentinelLocked(path string) bool {
	return c.observeSentinelWithLocked(path, &c.sentinelObserved)
}

func (c *Controller) observeSentinelWithLocked(path string, observed *atomic.Bool) bool {
	if path == "" {
		observed.Store(false)
		return false
	}
	_, err := os.Stat(path)
	// Fail closed for stat errors other than file-not-found.
	active := err == nil || !errors.Is(err, os.ErrNotExist)
	if active && observed.CompareAndSwap(false, true) {
		c.deferredGeneration.Add(1)
	}
	if !active {
		observed.Store(false)
	}
	return active
}

func (c *Controller) clientIPAllowlisted(rt *runtimeCfg, remoteAddr string) bool {
	if rt == nil || len(rt.allowlistCIDRs) == 0 || remoteAddr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	for _, n := range rt.allowlistCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isAdminControlPath(escPath string) bool {
	return escPath == "/api/v1/killswitch" ||
		escPath == "/api/v1/killswitch/status" ||
		escPath == "/api/v1/containment" ||
		escPath == "/api/v1/containment/contain" ||
		escPath == "/api/v1/containment/release" ||
		escPath == "/api/v1/approvals" ||
		strings.HasPrefix(escPath, "/api/v1/approvals/")
}

func hasJSONRPCID(msg []byte) bool {
	var env struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(msg, &env) != nil {
		return false
	}
	return len(env.ID) > 0 && string(env.ID) != "null"
}

func maskTargetForStatus(id string) string {
	if len(id) <= 10 {
		return "sess:[REDACTED]"
	}
	return id[:8] + "..."
}

func (c *Controller) logEvent(eventType, scope, target, actor, msg string, verdict decision.Verdict) {
	if c == nil {
		return
	}
	var sessionID, agentID string
	safeTarget := redact.SanitizeLogString(target)
	switch scope {
	case SourceSession:
		sessionID = target
		safeTarget = maskTargetForStatus(target)
	case SourceAgent:
		agentID = target
	}
	safeActor := redact.SanitizeLogString(actor)
	fullMsg := fmt.Sprintf("killswitch %s target=%s actor=%s %s", scope, safeTarget, safeActor, msg)
	if c.audit != nil {
		c.audit.Log(audit.Event{
			Type:       eventType,
			Verdict:    verdict,
			Layer:      "killswitch",
			ReasonCode: blockreason.KillSwitch,
			Target:     scope + ":" + safeTarget,
			Method:     safeActor,
			SessionID:  sessionID,
			AgentID:    agentID,
			Message:    fullMsg,
		})
	}
	if c.evidence != nil {
		dec := decision.Decision{
			Verdict:    verdict,
			Allowed:    verdict == decision.VerdictAllow || verdict == decision.VerdictWarn,
			Layer:      "killswitch",
			ReasonCode: blockreason.KillSwitch,
			Summary:    fullMsg,
			Transport:  "killswitch",
			SessionID:  sessionID,
			Metadata: map[string]string{
				decision.MetaAgentID:    agentID,
				decision.MetaKillSource: scope,
			},
		}
		_ = c.evidence.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: eventType,
			Category:  "killswitch_lifecycle",
			Operation: eventType,
			Target:    scope + ":" + safeTarget,
			Decision:  dec,
		})
	}
}
