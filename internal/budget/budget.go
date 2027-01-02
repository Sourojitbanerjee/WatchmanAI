// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package budget enforces per-session and per-agent Denial-of-Wallet limits
// (request count, tool-call rate, estimated token/USD spend) and a runaway
// identical tool-call circuit breaker without external dependencies.
package budget

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
)

const (
	maxTrackedKeys        = 4096
	defaultLoopWindow     = 60 * time.Second
	defaultWarnPercent    = 80
	defaultUSDPer1KTokens = 0.003
	maxWindowTimestamps   = 1024
)

type keyState struct {
	requests       int
	estimatedToks  int64
	lastSeen       time.Time
	warnedPct      bool
	toolCalls      []time.Time
	identicalCalls map[string][]time.Time
}

// Limiter tracks bounded per-session/per-agent usage counters and detects
// runaway identical tool-call loops.
type Limiter struct {
	cfg config.BudgetConfig
	now func() time.Time

	mu     sync.Mutex
	states map[string]*keyState
}

// New constructs a Limiter from cfg. Returns nil when budget enforcement is disabled.
func New(cfg config.BudgetConfig) *Limiter {
	if !cfg.Enabled {
		return nil
	}
	return &Limiter{
		cfg:    cfg,
		now:    time.Now,
		states: make(map[string]*keyState),
	}
}

// CheckRequest records one request/message for scopeKey and returns a decision
// when request-count or token/cost budgets are reached.
func (l *Limiter) CheckRequest(scopeKey, transport string, payloadBytes int) decision.Decision {
	if l == nil || !l.cfg.Enabled {
		return decision.Allow(transport, "budget")
	}
	key := normalizeKey(scopeKey)
	now := l.now()
	addTokens := int64((max(0, payloadBytes) + 3) / 4)

	l.mu.Lock()
	st := l.getOrCreateLocked(key, now)
	st.requests++
	st.estimatedToks += addTokens
	st.lastSeen = now

	reqCount := st.requests
	toks := st.estimatedToks
	costUSD := float64(toks) / 1000.0 * defaultUSDPer1KTokens
	alreadyWarned := st.warnedPct

	warnPct := l.cfg.WarnThresholdPercent
	if warnPct <= 0 {
		warnPct = defaultWarnPercent
	}
	shouldWarn := false
	warnMsg := ""
	if !alreadyWarned {
		if l.cfg.MaxRequestsPerSession > 0 && reqCount*100 >= l.cfg.MaxRequestsPerSession*warnPct && reqCount <= l.cfg.MaxRequestsPerSession {
			shouldWarn = true
			warnMsg = fmt.Sprintf("session request budget at %d/%d", reqCount, l.cfg.MaxRequestsPerSession)
		} else if l.cfg.MaxEstimatedTokens > 0 && toks*100 >= l.cfg.MaxEstimatedTokens*int64(warnPct) && toks <= l.cfg.MaxEstimatedTokens {
			shouldWarn = true
			warnMsg = fmt.Sprintf("session token budget at %d/%d", toks, l.cfg.MaxEstimatedTokens)
		} else if l.cfg.MaxCostUSD > 0 && costUSD*100.0 >= l.cfg.MaxCostUSD*float64(warnPct) && costUSD <= l.cfg.MaxCostUSD {
			shouldWarn = true
			warnMsg = fmt.Sprintf("session estimated spend at $%.4f/$%.4f", costUSD, l.cfg.MaxCostUSD)
		}
		if shouldWarn {
			st.warnedPct = true
		}
	}
	l.mu.Unlock()

	if l.cfg.MaxRequestsPerSession > 0 && reqCount > l.cfg.MaxRequestsPerSession {
		return l.violation(transport, "budget_max_requests", blockreason.BudgetExceeded,
			fmt.Sprintf("session exceeded max_requests_per_session (%d/%d)", reqCount, l.cfg.MaxRequestsPerSession))
	}
	if l.cfg.MaxEstimatedTokens > 0 && toks > l.cfg.MaxEstimatedTokens {
		return l.violation(transport, "budget_max_tokens", blockreason.BudgetExceeded,
			fmt.Sprintf("session exceeded max_estimated_tokens (%d/%d)", toks, l.cfg.MaxEstimatedTokens))
	}
	if l.cfg.MaxCostUSD > 0 && costUSD > l.cfg.MaxCostUSD {
		return l.violation(transport, "budget_max_cost_usd", blockreason.BudgetExceeded,
			fmt.Sprintf("session exceeded max_cost_usd ($%.4f/$%.4f)", costUSD, l.cfg.MaxCostUSD))
	}
	if shouldWarn {
		f := finding.Finding{
			ID:       finding.DeterministicID("budget", key, "threshold_warning"),
			Scanner:  "budget",
			RuleID:   "budget_warning_threshold",
			Category: finding.CategoryDataBudget,
			Severity: config.SeverityMedium,
			Action:   config.ActionWarn,
			Location: "session:" + key,
			Reason:   warnMsg,
		}
		return decision.Warn(transport, "budget", blockreason.BudgetExceeded, warnMsg, f)
	}
	return decision.Allow(transport, "budget")
}

// ObserveResponseTokens accounts for response payload tokens against scopeKey.
func (l *Limiter) ObserveResponseTokens(scopeKey string, responseBytes int) decision.Decision {
	if l == nil || !l.cfg.Enabled || responseBytes <= 0 {
		return decision.Allow("", "budget")
	}
	key := normalizeKey(scopeKey)
	addTokens := int64((responseBytes + 3) / 4)
	now := l.now()

	l.mu.Lock()
	st := l.getOrCreateLocked(key, now)
	st.estimatedToks += addTokens
	st.lastSeen = now
	toks := st.estimatedToks
	costUSD := float64(toks) / 1000.0 * defaultUSDPer1KTokens
	l.mu.Unlock()

	if l.cfg.MaxEstimatedTokens > 0 && toks > l.cfg.MaxEstimatedTokens {
		return l.violation("", "budget_max_tokens", blockreason.BudgetExceeded,
			fmt.Sprintf("session exceeded max_estimated_tokens (%d/%d)", toks, l.cfg.MaxEstimatedTokens))
	}
	if l.cfg.MaxCostUSD > 0 && costUSD > l.cfg.MaxCostUSD {
		return l.violation("", "budget_max_cost_usd", blockreason.BudgetExceeded,
			fmt.Sprintf("session exceeded max_cost_usd ($%.4f/$%.4f)", costUSD, l.cfg.MaxCostUSD))
	}
	return decision.Allow("", "budget")
}

// CheckToolCall enforces tool-call rate caps and detects repeated identical
// tool invocations within loop_window_seconds (runaway loop circuit breaker).
func (l *Limiter) CheckToolCall(scopeKey, transport, toolName string, args []byte) decision.Decision {
	if l == nil || !l.cfg.Enabled {
		return decision.Allow(transport, "budget")
	}
	key := normalizeKey(scopeKey)
	now := l.now()
	loopWin := defaultLoopWindow
	if l.cfg.LoopWindowSeconds > 0 {
		loopWin = time.Duration(l.cfg.LoopWindowSeconds) * time.Second
	}
	sum := sha256.Sum256(append([]byte(toolName+"\x00"), args...))
	sig := hex.EncodeToString(sum[:12])

	l.mu.Lock()
	st := l.getOrCreateLocked(key, now)
	st.lastSeen = now

	st.toolCalls = pruneWindow(st.toolCalls, now.Add(-time.Minute))
	st.toolCalls = appendBounded(st.toolCalls, now, maxWindowTimestamps)
	callsPerMin := len(st.toolCalls)

	if st.identicalCalls == nil {
		st.identicalCalls = make(map[string][]time.Time)
	}
	// Garbage-collect stale signatures boundedly.
	if len(st.identicalCalls) > 256 {
		cutoff := now.Add(-loopWin)
		for k, ts := range st.identicalCalls {
			ts = pruneWindow(ts, cutoff)
			if len(ts) == 0 {
				delete(st.identicalCalls, k)
			} else {
				st.identicalCalls[k] = ts
			}
		}
	}
	loopHits := pruneWindow(st.identicalCalls[sig], now.Add(-loopWin))
	loopHits = appendBounded(loopHits, now, maxWindowTimestamps)
	st.identicalCalls[sig] = loopHits
	identCount := len(loopHits)
	l.mu.Unlock()

	if l.cfg.MaxToolCallsPerMin > 0 && callsPerMin > l.cfg.MaxToolCallsPerMin {
		return l.violation(transport, "budget_tool_rate", blockreason.BudgetExceeded,
			fmt.Sprintf("tool call rate %d/min exceeded limit %d/min", callsPerMin, l.cfg.MaxToolCallsPerMin))
	}
	if l.cfg.MaxIdenticalToolCalls > 0 && identCount > l.cfg.MaxIdenticalToolCalls {
		return l.violation(transport, "loop_circuit_breaker", blockreason.LoopCircuitBreaker,
			fmt.Sprintf("identical tool call %q repeated %d times within %s (limit %d)",
				toolName, identCount, loopWin, l.cfg.MaxIdenticalToolCalls))
	}
	return decision.Allow(transport, "budget")
}

func (l *Limiter) violation(transport, ruleID string, reason blockreason.Reason, msg string) decision.Decision {
	action := l.cfg.Action
	if action == "" {
		action = config.ActionBlock
	}
	f := finding.Finding{
		ID:       finding.DeterministicID("budget", ruleID, msg),
		Scanner:  "budget",
		RuleID:   ruleID,
		Category: finding.CategoryDataBudget,
		Severity: config.SeverityHigh,
		Action:   action,
		Location: "budget:" + ruleID,
		Reason:   msg,
	}
	if action == config.ActionWarn {
		return decision.Warn(transport, "budget", reason, msg, f)
	}
	return decision.Block(transport, "budget", reason, msg, f)
}

func (l *Limiter) getOrCreateLocked(key string, now time.Time) *keyState {
	if st, ok := l.states[key]; ok {
		return st
	}
	if len(l.states) >= maxTrackedKeys {
		// Evict the least-recently-seen entry to stay strictly memory-bounded.
		oldestKey := ""
		var oldestTime time.Time
		for k, v := range l.states {
			if oldestKey == "" || v.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastSeen
			}
		}
		if oldestKey != "" {
			delete(l.states, oldestKey)
		}
	}
	st := &keyState{lastSeen: now}
	l.states[key] = st
	return st
}

func normalizeKey(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return "default"
	}
	return t
}

func pruneWindow(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	return append([]time.Time(nil), ts[idx:]...)
}

func appendBounded(ts []time.Time, t time.Time, maxLen int) []time.Time {
	ts = append(ts, t)
	if len(ts) > maxLen {
		ts = ts[len(ts)-maxLen:]
	}
	return ts
}
