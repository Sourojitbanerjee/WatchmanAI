// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package killswitch

import (
	"errors"
	"sync"
	"sync/atomic"
)

const (
	defaultMaxRegistryConns   = 4096
	defaultMaxPerSessionConns = 64
)

var (
	// ErrConnLimitReached indicates the global connection registry cap was reached.
	ErrConnLimitReached = errors.New("killswitch: global connection limit reached")
	// ErrSessionConnLimitReached indicates a single session reached its concurrent connection cap.
	ErrSessionConnLimitReached = errors.New("killswitch: per-session connection limit reached")
)

// connEntry represents an active connection, tunnel, or stream that can be
// immediately cancelled when a matching kill-switch or hard-containment rule engages.
type connEntry struct {
	sessionID string
	agentID   string
	cancel    func()
}

// ConnRegistry tracks active runtime handles scoped by optional session and agent IDs.
// It enables immediate termination of existing WebSocket relays, CONNECT tunnels, and
// long-lived HTTP/MCP streams without holding transport locks across user callbacks.
type ConnRegistry struct {
	nextID        atomic.Uint64
	mu            sync.Mutex
	conns         map[uint64]connEntry
	sessionCounts map[string]int
	maxConns      int
	maxPerSession int
}

// NewConnRegistry creates an empty ConnRegistry with safe default bounds.
func NewConnRegistry() *ConnRegistry {
	return NewConnRegistryWithLimits(defaultMaxRegistryConns, defaultMaxPerSessionConns)
}

// NewConnRegistryWithLimits creates a ConnRegistry bounded by maxConns globally
// and maxPerSession per non-empty sessionID. Non-positive values fall back to safe defaults.
func NewConnRegistryWithLimits(maxConns, maxPerSession int) *ConnRegistry {
	if maxConns <= 0 {
		maxConns = defaultMaxRegistryConns
	}
	if maxPerSession <= 0 {
		maxPerSession = defaultMaxPerSessionConns
	}
	return &ConnRegistry{
		conns:         make(map[uint64]connEntry),
		sessionCounts: make(map[string]int),
		maxConns:      maxConns,
		maxPerSession: maxPerSession,
	}
}

// Register adds an active cancel callback and returns a unique registration ID
// that should be passed to Unregister when the connection ends normally.
// For backward compatibility, Register does not return capacity errors; use
// RegisterBounded when enforcing connection limits.
func (r *ConnRegistry) Register(sessionID, agentID string, cancel func()) uint64 {
	if r == nil || cancel == nil {
		return 0
	}
	id := r.nextID.Add(1)
	r.mu.Lock()
	r.ensureMapsLocked()
	r.conns[id] = connEntry{
		sessionID: sessionID,
		agentID:   agentID,
		cancel:    cancel,
	}
	if sessionID != "" {
		r.sessionCounts[sessionID]++
	}
	r.mu.Unlock()
	return id
}

// RegisterBounded enforces global and per-session connection caps before registering.
func (r *ConnRegistry) RegisterBounded(sessionID, agentID string, cancel func()) (uint64, error) {
	if r == nil || cancel == nil {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	maxConns := r.maxConns
	if maxConns <= 0 {
		maxConns = defaultMaxRegistryConns
	}
	if len(r.conns) >= maxConns {
		return 0, ErrConnLimitReached
	}
	if sessionID != "" {
		maxPerSession := r.maxPerSession
		if maxPerSession <= 0 {
			maxPerSession = defaultMaxPerSessionConns
		}
		if r.sessionCounts[sessionID] >= maxPerSession {
			return 0, ErrSessionConnLimitReached
		}
	}
	id := r.nextID.Add(1)
	r.conns[id] = connEntry{
		sessionID: sessionID,
		agentID:   agentID,
		cancel:    cancel,
	}
	if sessionID != "" {
		r.sessionCounts[sessionID]++
	}
	return id, nil
}

func (r *ConnRegistry) ensureMapsLocked() {
	if r.conns == nil {
		r.conns = make(map[uint64]connEntry)
	}
	if r.sessionCounts == nil {
		r.sessionCounts = make(map[string]int)
	}
}

// Unregister removes a handle once the connection completes or closes.
func (r *ConnRegistry) Unregister(id uint64) {
	if r == nil || id == 0 {
		return
	}
	r.mu.Lock()
	if entry, ok := r.conns[id]; ok {
		delete(r.conns, id)
		r.decrementSessionLocked(entry.sessionID)
	}
	r.mu.Unlock()
}

func (r *ConnRegistry) decrementSessionLocked(sessionID string) {
	if sessionID == "" || r.sessionCounts == nil {
		return
	}
	if c := r.sessionCounts[sessionID]; c <= 1 {
		delete(r.sessionCounts, sessionID)
	} else {
		r.sessionCounts[sessionID] = c - 1
	}
}

// ActiveCount returns the number of currently registered active handles.
func (r *ConnRegistry) ActiveCount() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// Len is an alias for ActiveCount.
func (r *ConnRegistry) Len() int {
	return r.ActiveCount()
}

// SessionLen returns the number of active handles registered for sessionID.
func (r *ConnRegistry) SessionLen(sessionID string) int {
	if r == nil || sessionID == "" {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessionCounts[sessionID]
}

// CloseMatching immediately invokes cancel on all tracked handles matching the
// target scope (sessionID, agentID) or all handles when all=true. Cancelled
// callbacks run outside the registry lock to avoid deadlocks.
func (r *ConnRegistry) CloseMatching(all bool, sessionID, agentID string) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	var victims []func()
	for id, entry := range r.conns {
		match := all ||
			(sessionID != "" && entry.sessionID == sessionID) ||
			(agentID != "" && entry.agentID == agentID)
		if match {
			if entry.cancel != nil {
				victims = append(victims, entry.cancel)
			}
			delete(r.conns, id)
			r.decrementSessionLocked(entry.sessionID)
		}
	}
	r.mu.Unlock()

	for _, fn := range victims {
		fn()
	}
	return len(victims)
}
