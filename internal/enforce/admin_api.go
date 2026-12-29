// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/containment"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/protocol"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

const (
	adminMaxBodyBytes     = 16 * 1024
	authMaxFailuresWindow = 10
	authFailureWindow     = 5 * time.Minute
	authMaxTrackedIPs     = 1024
	authMaxTrustedIPs     = 256
	authTrustedIPTTL      = time.Hour
)

type authBucket struct {
	failures    int
	windowStart time.Time
	lastSeen    time.Time
}

// AdminHandler serves authenticated HTTP administrative controls for Watchman's
// kill switch, runtime containment, and operator approval workflows.
// Unauthenticated requests are unconditionally rejected (503 if no bearer token
// is configured; 401/429 otherwise).
type AdminHandler struct {
	engine *Engine
	now    func() time.Time

	authMu           sync.Mutex
	failures         map[string]authBucket
	overflow         authBucket
	overflowGen      uint64
	overflowInFlight int
	trustedIPs       map[string]time.Time
}

// NewAdminHandler creates an authenticated AdminHandler backed by engine.
func NewAdminHandler(engine *Engine) *AdminHandler {
	return &AdminHandler{
		engine:     engine,
		now:        time.Now,
		failures:   make(map[string]authBucket),
		trustedIPs: make(map[string]time.Time),
	}
}

// ServeHTTP dispatches /api/v1/{killswitch,containment,approvals} endpoints strictly.
func (h *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.engine == nil {
		http.Error(w, "admin handler unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := protocol.ValidateRequest(r); err != nil {
		http.Error(w, "malformed or ambiguous admin request", http.StatusBadRequest)
		return
	}
	if !h.authenticate(w, r) {
		return
	}

	escPath := r.URL.EscapedPath()
	switch {
	case escPath == "/api/v1/killswitch/status":
		h.handleKillSwitchStatus(w, r)
	case escPath == "/api/v1/killswitch":
		h.handleKillSwitchToggle(w, r)
	case escPath == "/api/v1/containment":
		h.handleContainmentList(w, r)
	case escPath == "/api/v1/containment/contain":
		h.handleContainmentApply(w, r)
	case escPath == "/api/v1/containment/release":
		h.handleContainmentRelease(w, r)
	case escPath == "/api/v1/approvals":
		h.handleApprovalsList(w, r)
	case strings.HasPrefix(escPath, "/api/v1/approvals/"):
		h.handleApprovalAction(w, r, escPath)
	default:
		http.Error(w, "unknown admin endpoint", http.StatusNotFound)
	}
}

func (h *AdminHandler) authenticate(w http.ResponseWriter, r *http.Request) bool {
	var expected string
	if h.engine.KillSwitch != nil {
		expected = h.engine.KillSwitch.APIToken()
	}
	if expected == "" {
		http.Error(w, "administrative API disabled: no kill_switch.api_token configured", http.StatusServiceUnavailable)
		return false
	}
	token := extractBearer(r)
	if token == "" {
		h.logAuthFailure(r, "missing admin bearer token")
		w.Header().Set("WWW-Authenticate", `Bearer realm="watchman-admin"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}

	clientKey := clientAddrKey(r.RemoteAddr)
	now := h.now()

	// Check & reserve auth slot BEFORE timing-safe compare to prevent parallel brute-force bursts.
	// When all tracked IP slots are actively locked out:
	//   - Previously authenticated operator IPs (trustedIPs, never tracked as failing) bypass the
	//     overflow bucket so unrelated distributed failures cannot lock them out; any invalid token
	//     immediately evicts the IP from trustedIPs and counts against overflow.
	//   - Unknown IPs reserve an in-flight overflow slot (NOT a failure). Failures are committed
	//     only when token verification fails; valid auth releases its own reservation without
	//     clearing prior accumulated overflow failures.
	h.authMu.Lock()
	h.pruneExpiredAuthBucketsLocked(now)
	var (
		useOverflow bool
		usedTrusted bool
		overflowGen uint64
	)
	b, exists := h.failures[clientKey]
	if !exists && len(h.failures) >= authMaxTrackedIPs {
		if victim, ok := h.evictLowestAuthBucketLocked(); ok {
			delete(h.failures, victim)
		} else if _, trusted := h.trustedIPs[clientKey]; trusted {
			usedTrusted = true
		} else {
			useOverflow = true
			if h.overflow.windowStart.IsZero() || now.Sub(h.overflow.windowStart) > authFailureWindow {
				h.overflow = authBucket{windowStart: now}
				h.overflowInFlight = 0
				h.overflowGen++
			}
			overflowGen = h.overflowGen
			if h.overflow.failures+h.overflowInFlight >= authMaxFailuresWindow {
				h.authMu.Unlock()
				w.Header().Set("Retry-After", "60")
				http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
				return false
			}
			h.overflowInFlight++
			h.overflow.lastSeen = now
		}
	}
	if !useOverflow && !usedTrusted {
		if b.windowStart.IsZero() || now.Sub(b.windowStart) > authFailureWindow {
			b = authBucket{failures: 0, windowStart: now}
		}
		if b.failures >= authMaxFailuresWindow {
			h.authMu.Unlock()
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
			return false
		}
		b.failures++
		b.lastSeen = now
		h.failures[clientKey] = b
	}
	h.authMu.Unlock()

	gotDigest := sha256.Sum256([]byte(token))
	expDigest := sha256.Sum256([]byte(expected))
	valid := subtle.ConstantTimeCompare(gotDigest[:], expDigest[:]) == 1

	h.authMu.Lock()
	switch {
	case useOverflow:
		if h.overflowGen == overflowGen {
			if h.overflowInFlight > 0 {
				h.overflowInFlight--
			}
			if !valid {
				h.overflow.failures++
				h.overflow.lastSeen = now
			}
		}
		if valid {
			h.recordTrustedIPLocked(clientKey, now)
		}
	case usedTrusted:
		if valid {
			h.recordTrustedIPLocked(clientKey, now)
		} else {
			delete(h.trustedIPs, clientKey)
			if h.overflow.windowStart.IsZero() || now.Sub(h.overflow.windowStart) > authFailureWindow {
				h.overflow = authBucket{windowStart: now}
				h.overflowInFlight = 0
				h.overflowGen++
			}
			h.overflow.failures++
			h.overflow.lastSeen = now
		}
	default:
		if valid {
			delete(h.failures, clientKey)
			h.recordTrustedIPLocked(clientKey, now)
		} else {
			delete(h.trustedIPs, clientKey)
		}
	}
	h.authMu.Unlock()

	if !valid {
		h.logAuthFailure(r, "invalid admin bearer token presented")
		w.Header().Set("WWW-Authenticate", `Bearer realm="watchman-admin"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (h *AdminHandler) logAuthFailure(r *http.Request, message string) {
	if h == nil || h.engine == nil || h.engine.Audit == nil || r == nil {
		return
	}
	h.engine.Audit.Log(audit.Event{
		Type:       "admin_auth_failed",
		Verdict:    decision.VerdictBlock,
		Layer:      "admin_api",
		ReasonCode: blockreason.MCPSessionBinding,
		Method:     r.Method,
		Target:     r.URL.EscapedPath(),
		ClientIP:   clientAddrKey(r.RemoteAddr),
		Message:    message,
	})
}

func (h *AdminHandler) handleKillSwitchStatus(w http.ResponseWriter, r *http.Request) {
	if h.engine.KillSwitch == nil {
		http.Error(w, "kill switch unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, h.engine.KillSwitch.Status())
}

func (h *AdminHandler) handleKillSwitchToggle(w http.ResponseWriter, r *http.Request) {
	if h.engine.KillSwitch == nil {
		http.Error(w, "kill switch unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Active *bool  `json:"active"`
		Scope  string `json:"scope,omitempty"`  // "global" (default), "agent", "session"
		Target string `json:"target,omitempty"` // required when scope is "agent" or "session"
		Actor  string `json:"actor,omitempty"`
		Reason string `json:"reason,omitempty"`
	}
	if !decodeStrictBody(w, r, &req) {
		return
	}
	if req.Active == nil {
		http.Error(w, `missing required field "active"`, http.StatusBadRequest)
		return
	}
	actor := firstNonEmpty(req.Actor, "admin_api")
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "global"
	}

	switch scope {
	case "global":
		closed := h.engine.KillSwitch.SetAPI(*req.Active, actor, req.Reason)
		writeJSON(w, http.StatusOK, map[string]any{
			"active":             *req.Active,
			"scope":              "global",
			"closed_connections": closed,
		})
	case "agent":
		if strings.TrimSpace(req.Target) == "" {
			http.Error(w, `field "target" is required for agent kill switch`, http.StatusBadRequest)
			return
		}
		if *req.Active {
			closed, err := h.engine.KillSwitch.KillAgent(req.Target, actor, req.Reason)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, killswitch.ErrCapacity) {
					status = http.StatusServiceUnavailable
				}
				http.Error(w, redact.SanitizeLogString(err.Error()), status)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"active": true, "scope": "agent", "target": req.Target, "closed_connections": closed})
		} else {
			released := h.engine.KillSwitch.ReleaseAgent(req.Target, actor, req.Reason)
			writeJSON(w, http.StatusOK, map[string]any{"active": false, "scope": "agent", "target": req.Target, "released": released})
		}
	case "session":
		if strings.TrimSpace(req.Target) == "" {
			http.Error(w, `field "target" is required for session kill switch`, http.StatusBadRequest)
			return
		}
		if *req.Active {
			closed, err := h.engine.KillSwitch.KillSession(req.Target, actor, req.Reason)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, killswitch.ErrCapacity) {
					status = http.StatusServiceUnavailable
				}
				http.Error(w, redact.SanitizeLogString(err.Error()), status)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"active": true, "scope": "session", "closed_connections": closed})
		} else {
			released := h.engine.KillSwitch.ReleaseSession(req.Target, actor, req.Reason)
			writeJSON(w, http.StatusOK, map[string]any{"active": false, "scope": "session", "released": released})
		}
	default:
		http.Error(w, fmt.Sprintf("invalid scope %q", req.Scope), http.StatusBadRequest)
	}
}

func (h *AdminHandler) handleContainmentList(w http.ResponseWriter, r *http.Request) {
	if h.engine.Containment == nil {
		http.Error(w, "containment unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	recs := h.engine.Containment.List()
	for i := range recs {
		if recs[i].Scope == containment.ScopeSession {
			recs[i].Target = maskSessionTarget(recs[i].Target)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": recs})
}

func (h *AdminHandler) handleContainmentApply(w http.ResponseWriter, r *http.Request) {
	if h.engine.Containment == nil {
		http.Error(w, "containment unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Scope           string `json:"scope"`
		Target          string `json:"target"`
		Tier            string `json:"tier"`
		DurationSeconds int    `json:"duration_seconds,omitempty"`
		Actor           string `json:"actor,omitempty"`
		Reason          string `json:"reason,omitempty"`
	}
	if !decodeStrictBody(w, r, &req) {
		return
	}
	if req.DurationSeconds < 0 || req.DurationSeconds > 366*24*3600 {
		http.Error(w, "duration_seconds is out of range", http.StatusBadRequest)
		return
	}
	actor := firstNonEmpty(req.Actor, "admin_api")
	dur := time.Duration(req.DurationSeconds) * time.Second
	var rec containment.Record
	var err error
	switch strings.ToLower(strings.TrimSpace(req.Scope)) {
	case "", containment.ScopeSession:
		rec, err = h.engine.Containment.ContainSession(req.Target, req.Tier, actor, req.Reason, dur)
	case containment.ScopeAgent:
		rec, err = h.engine.Containment.ContainAgent(req.Target, req.Tier, actor, req.Reason, dur)
	default:
		http.Error(w, fmt.Sprintf("invalid containment scope %q", req.Scope), http.StatusBadRequest)
		return
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, containment.ErrCapacity) {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, redact.SanitizeLogString(err.Error()), status)
		return
	}
	if rec.Scope == containment.ScopeSession {
		rec.Target = maskSessionTarget(rec.Target)
	}
	writeJSON(w, http.StatusOK, rec)
}

func (h *AdminHandler) handleContainmentRelease(w http.ResponseWriter, r *http.Request) {
	if h.engine.Containment == nil {
		http.Error(w, "containment unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Scope      string `json:"scope"`
		Target     string `json:"target,omitempty"`
		SessionRef string `json:"session_ref,omitempty"`
		Actor      string `json:"actor,omitempty"`
		Reason     string `json:"reason,omitempty"`
	}
	if !decodeStrictBody(w, r, &req) {
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	hasTarget := strings.TrimSpace(req.Target) != ""
	hasRef := strings.TrimSpace(req.SessionRef) != ""
	if !hasTarget && !hasRef {
		http.Error(w, `either "target" or "session_ref" is required`, http.StatusBadRequest)
		return
	}
	if hasTarget && hasRef {
		http.Error(w, `fields "target" and "session_ref" are mutually exclusive`, http.StatusBadRequest)
		return
	}
	actor := firstNonEmpty(req.Actor, "admin_api")
	if hasRef {
		if scope != "" && scope != containment.ScopeSession {
			http.Error(w, `field "session_ref" is valid only for session scope`, http.StatusBadRequest)
			return
		}
		released, err := h.engine.Containment.ReleaseSessionByRef(req.SessionRef, actor, req.Reason)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, containment.ErrSessionRefNotFound) {
				status = http.StatusNotFound
			}
			http.Error(w, redact.SanitizeLogString(err.Error()), status)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"released": released, "session_ref": strings.TrimSpace(req.SessionRef)})
		return
	}
	var released bool
	switch scope {
	case "", containment.ScopeSession:
		released = h.engine.Containment.ReleaseSession(req.Target, actor, req.Reason)
	case containment.ScopeAgent:
		released = h.engine.Containment.ReleaseAgent(req.Target, actor, req.Reason)
	default:
		http.Error(w, fmt.Sprintf("invalid containment scope %q", req.Scope), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"released": released})
}

func (h *AdminHandler) handleApprovalsList(w http.ResponseWriter, r *http.Request) {
	if h.engine.Approvals == nil {
		http.Error(w, "approvals unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	statusFilter := r.URL.Query().Get("status")
	recs := h.engine.Approvals.List(statusFilter)
	for i := range recs {
		recs[i].Binding.SessionID = maskSessionTarget(recs[i].Binding.SessionID)
		recs[i].ConfirmCode = "" // never expose TTY confirm secret over HTTP list responses
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": recs})
}

func (h *AdminHandler) handleApprovalAction(w http.ResponseWriter, r *http.Request, escPath string) {
	if h.engine.Approvals == nil {
		http.Error(w, "approvals unavailable", http.StatusServiceUnavailable)
		return
	}
	trimmed := strings.TrimPrefix(escPath, "/api/v1/approvals/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || parts[0] == "" || strings.ContainsAny(parts[0], "\x00..") {
		http.Error(w, "invalid approval action path", http.StatusBadRequest)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Approver string `json:"approver"`
		Reason   string `json:"reason,omitempty"`
	}
	if !decodeStrictBody(w, r, &req) {
		return
	}
	approver := firstNonEmpty(req.Approver, "admin_api")

	var rec approval.Record
	var err error
	switch parts[1] {
	case "approve":
		rec, err = h.engine.Approvals.Grant(parts[0], approver, req.Reason)
	case "deny":
		rec, err = h.engine.Approvals.Deny(parts[0], approver, req.Reason)
	default:
		http.Error(w, "unknown approval action", http.StatusNotFound)
		return
	}
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, approval.ErrNotFound):
			status = http.StatusNotFound
		case errors.Is(err, approval.ErrReplay), errors.Is(err, approval.ErrExpired), errors.Is(err, approval.ErrDenied):
			status = http.StatusConflict
		}
		http.Error(w, redact.SanitizeLogString(err.Error()), status)
		return
	}
	rec.Binding.SessionID = maskSessionTarget(rec.Binding.SessionID)
	rec.ConfirmCode = ""
	writeJSON(w, http.StatusOK, rec)
}

func decodeStrictBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, adminMaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid or oversized request body", http.StatusBadRequest)
		return false
	}
	if err := jsonscan.ValidateFoldedKeys(raw, 16); err != nil {
		http.Error(w, "invalid JSON payload: "+redact.SanitizeLogString(err.Error()), http.StatusBadRequest)
		return false
	}
	if err := jsonscan.DecodeStrict(raw, dst); err != nil {
		http.Error(w, "invalid JSON fields: "+redact.SanitizeLogString(err.Error()), http.StatusBadRequest)
		return false
	}
	return true
}

func (h *AdminHandler) pruneExpiredAuthBucketsLocked(now time.Time) {
	for k, b := range h.failures {
		if b.windowStart.IsZero() || now.Sub(b.windowStart) > authFailureWindow {
			delete(h.failures, k)
		}
	}
	if !h.overflow.windowStart.IsZero() && now.Sub(h.overflow.windowStart) > authFailureWindow {
		h.overflow = authBucket{}
		h.overflowInFlight = 0
		h.overflowGen++
	}
	for k, lastOK := range h.trustedIPs {
		if lastOK.IsZero() || now.Sub(lastOK) > authTrustedIPTTL {
			delete(h.trustedIPs, k)
		}
	}
}

// recordTrustedIPLocked records a recently authenticated client IP in a
// bounded LRU map so unrelated distributed failures cannot lock out known
// valid operators during overflow saturation.
func (h *AdminHandler) recordTrustedIPLocked(clientKey string, now time.Time) {
	if h.trustedIPs == nil {
		h.trustedIPs = make(map[string]time.Time)
	}
	if _, exists := h.trustedIPs[clientKey]; !exists && len(h.trustedIPs) >= authMaxTrustedIPs {
		var (
			oldestKey  string
			oldestTime time.Time
			found      bool
		)
		for k, ts := range h.trustedIPs {
			if !found || ts.Before(oldestTime) {
				oldestKey = k
				oldestTime = ts
				found = true
			}
		}
		if found {
			delete(h.trustedIPs, oldestKey)
		}
	}
	h.trustedIPs[clientKey] = now
}

// evictLowestAuthBucketLocked chooses a single non-blocked bucket to evict when
// the tracked IP table is at capacity. Actively locked-out buckets
// (failures >= authMaxFailuresWindow) are never evicted, and global flushing is
// never performed.
func (h *AdminHandler) evictLowestAuthBucketLocked() (string, bool) {
	var (
		victimKey    string
		victimBucket authBucket
		found        bool
	)
	for k, b := range h.failures {
		if b.failures >= authMaxFailuresWindow {
			continue
		}
		if !found ||
			b.failures < victimBucket.failures ||
			(b.failures == victimBucket.failures && b.lastSeen.Before(victimBucket.lastSeen)) ||
			(b.failures == victimBucket.failures && b.lastSeen.Equal(victimBucket.lastSeen) && b.windowStart.Before(victimBucket.windowStart)) {
			victimKey = k
			victimBucket = b
			found = true
		}
	}
	return victimKey, found
}

func maskSessionTarget(target string) string {
	id := redact.SanitizeLogString(strings.TrimSpace(target))
	if id == "" {
		return ""
	}
	if len(id) > 10 {
		return id[:8] + "..."
	}
	return "sess:[REDACTED]"
}

func extractBearer(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) > len(prefix) && auth[:len(prefix)] == prefix {
		return strings.TrimSpace(auth[len(prefix):])
	}
	return ""
}

func clientAddrKey(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = strings.TrimSpace(h)
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

var _ = config.ActionBlock
