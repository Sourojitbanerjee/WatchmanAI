// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package killswitch

import (
	"sync"
	"sync/atomic"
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
	nextID atomic.Uint64
	mu     sync.Mutex
	conns  map[uint64]connEntry
}

// NewConnRegistry creates an empty ConnRegistry.
func NewConnRegistry() *ConnRegistry {
	return &ConnRegistry{
		conns: make(map[uint64]connEntry),
	}
}

// Register adds an active cancel callback and returns a unique registration ID
// that should be passed to Unregister when the connection ends normally.
func (r *ConnRegistry) Register(sessionID, agentID string, cancel func()) uint64 {
	if r == nil || cancel == nil {
		return 0
	}
	id := r.nextID.Add(1)
	r.mu.Lock()
	if r.conns == nil {
		r.conns = make(map[uint64]connEntry)
	}
	r.conns[id] = connEntry{
		sessionID: sessionID,
		agentID:   agentID,
		cancel:    cancel,
	}
	r.mu.Unlock()
	return id
}

// Unregister removes a handle once the connection completes or closes.
func (r *ConnRegistry) Unregister(id uint64) {
	if r == nil || id == 0 {
		return
	}
	r.mu.Lock()
	delete(r.conns, id)
	r.mu.Unlock()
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
		}
	}
	r.mu.Unlock()

	for _, fn := range victims {
		fn()
	}
	return len(victims)
}
