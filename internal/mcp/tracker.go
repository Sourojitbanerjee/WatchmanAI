// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"sync"
)

const maxTrackedRequests = 10000

// RequestMeta describes an outbound MCP JSON-RPC request tracked for response validation.
type RequestMeta struct {
	ID         json.RawMessage
	Method     string
	ToolName   string
	SessionID  string
	IsA2A      bool
	RequestRaw []byte
}

// RequestTracker validates that inbound server responses correlate to active
// client-initiated request IDs, preventing unsolicited response injection.
type RequestTracker struct {
	mu      sync.Mutex
	pending map[string]RequestMeta
	order   []string
	seeded  bool
	strict  bool
}

// NewRequestTracker creates a standard tracker that activates ID enforcement once
// the first client request ID is recorded.
func NewRequestTracker() *RequestTracker {
	return &RequestTracker{
		pending: make(map[string]RequestMeta),
	}
}

// NewStrictRequestTracker creates a tracker initialized with known request IDs
// where any unmatched response ID is rejected immediately.
func NewStrictRequestTracker(ids ...json.RawMessage) *RequestTracker {
	t := NewRequestTracker()
	t.seeded = true
	t.strict = true
	for _, id := range ids {
		t.Track(RequestMeta{ID: id})
	}
	return t
}

// Track registers a pending outbound request ID. Notifications (missing/null ID) are ignored.
func (t *RequestTracker) Track(meta RequestMeta) {
	if t == nil {
		return
	}
	key := canonicalIDKey(meta.ID)
	if key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seeded = true
	if _, exists := t.pending[key]; !exists {
		if len(t.order) >= maxTrackedRequests {
			evict := t.order[0]
			t.order = t.order[1:]
			delete(t.pending, evict)
		}
		t.order = append(t.order, key)
	}
	meta.ID = append([]byte(nil), meta.ID...)
	t.pending[key] = meta
}

// Consume checks whether an inbound response ID corresponds to an active pending
// request and removes it when found.
func (t *RequestTracker) Consume(rawID json.RawMessage) (meta RequestMeta, ok bool, unsolicited bool) {
	if t == nil {
		return RequestMeta{}, true, false
	}
	key := canonicalIDKey(rawID)
	t.mu.Lock()
	defer t.mu.Unlock()
	if key == "" {
		if t.strict {
			return RequestMeta{}, false, true
		}
		return RequestMeta{}, true, false
	}
	if !t.seeded {
		return RequestMeta{}, true, false
	}
	meta, found := t.pending[key]
	if !found {
		return RequestMeta{}, false, true
	}
	delete(t.pending, key)
	return meta, true, false
}

// DrainPending removes and returns all currently pending requests (e.g. on disconnect).
func (t *RequestTracker) DrainPending() []RequestMeta {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pending) == 0 {
		return nil
	}
	out := make([]RequestMeta, 0, len(t.pending))
	for _, k := range t.order {
		if meta, ok := t.pending[k]; ok {
			out = append(out, meta)
		}
	}
	t.pending = make(map[string]RequestMeta)
	t.order = nil
	return out
}

// PendingCount returns the number of currently unfulfilled client requests.
func (t *RequestTracker) PendingCount() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pending)
}

func canonicalIDKey(raw json.RawMessage) string {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || string(b) == "null" {
		return ""
	}
	if len(b) > 512 {
		return ""
	}
	// Canonicalize scalar numbers/strings so equivalent encodings match while
	// rejecting non-scalar IDs that different JSON parsers could interpret differently.
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return ""
	}
	switch v.(type) {
	case string, json.Number:
	default:
		return ""
	}
	if canon, err := json.Marshal(v); err == nil {
		return string(canon)
	}
	return ""
}
