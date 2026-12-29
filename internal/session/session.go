// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package session provides isolated, bounded, thread-safe per-session state
// management across Watchman's MCP and network proxy boundaries.
//
// Security invariant: state from one logical session MUST NEVER bleed into
// another session, and unbounded concurrent session creation cannot exhaust
// host memory (hard MaxSessions capacity + TTL eviction).
package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// MaxSessionIDBytes bounds caller-supplied or generated session identifiers.
	MaxSessionIDBytes = 256
	defaultMaxSess    = 256
	defaultTTL        = 30 * time.Minute
)

var (
	// ErrInvalidSessionID indicates a missing, oversized, or malformed session ID.
	ErrInvalidSessionID = errors.New("session: invalid session identifier")
	// ErrCapacity indicates the bounded session table is full.
	ErrCapacity = errors.New("session: concurrent session capacity reached")
	// ErrIdentityMismatch indicates a request attempted to reuse a session
	// initialized under a different client identity or binding token.
	ErrIdentityMismatch = errors.New("session: caller identity mismatch")
	// ErrNotInitialized indicates a non-initialize operation arrived on a
	// session that has not completed initialization when ordering is enforced.
	ErrNotInitialized = errors.New("session: not initialized")
)

// SignalType classifies session-level risk events.
type SignalType int

const (
	SignalWarning SignalType = iota
	SignalBlock
	SignalPoisoning
	SignalDrift
	SignalChain
)

// EscalationLabel maps numeric escalation levels to bounded strings.
func EscalationLabel(level int) string {
	switch {
	case level <= 0:
		return "normal"
	case level == 1:
		return "elevated"
	case level == 2:
		return "high"
	default:
		return "critical"
	}
}

// ValidateID checks that id is non-empty, <= MaxSessionIDBytes, and free of
// ASCII control characters or whitespace smuggling.
func ValidateID(id string) error {
	if id == "" || len(id) > MaxSessionIDBytes {
		return ErrInvalidSessionID
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= 0x20 || c >= 0x7f {
			return ErrInvalidSessionID
		}
	}
	return nil
}

// NewOpaqueID generates a cryptographically random 43-char URL-safe session ID.
func NewOpaqueID() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate session ID: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// State holds strictly isolated security state for a single logical session.
type State struct {
	mu sync.RWMutex

	id              string
	clientIdentity  string
	agentID         string
	initialized     bool
	initCount       int
	protocolVersion string
	upstreamID      string
	createdAt       time.Time
	lastSeen        time.Time
	threatScore     float64
	escalationLevel int
	cleanStreak     int
	toolInventory   map[string]struct{}
	baselineLocked  bool
}

// AgentID returns the normalized agent identifier associated with this session.
func (s *State) AgentID() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.agentID
}

// BindAgent binds agentID onto the session, rejecting attempts to mutate an
// already bound non-empty agent identifier to prevent session hijacking.
func (s *State) BindAgent(agentID string) error {
	if s == nil {
		return nil
	}
	trimmed := strings.TrimSpace(agentID)
	if trimmed == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agentID != "" && s.agentID != trimmed {
		return ErrIdentityMismatch
	}
	s.agentID = trimmed
	return nil
}

// LastSeen returns the most recent session activity timestamp.
func (s *State) LastSeen() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSeen
}

// ID returns the immutable session identifier.
func (s *State) ID() string { return s.id }

// MarkInitializeStarted transitions or resets initialization state for id/identity.
// If identity is non-empty and differs from a bound identity, ErrIdentityMismatch
// is returned so another caller cannot hijack an existing session ID.
func (s *State) MarkInitializeStarted(clientIdentity, protocolVersion string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clientIdentity != "" && clientIdentity != "" && s.clientIdentity != clientIdentity {
		return ErrIdentityMismatch
	}
	if s.clientIdentity == "" {
		s.clientIdentity = clientIdentity
	}
	s.initCount++
	s.protocolVersion = protocolVersion
	s.lastSeen = now
	return nil
}

// CompleteInitialize marks the session initialized and stores an optional negotiated version.
func (s *State) CompleteInitialize(protocolVersion, upstreamSessionID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initialized = true
	if protocolVersion != "" {
		s.protocolVersion = protocolVersion
	}
	if upstreamSessionID != "" {
		s.upstreamID = upstreamSessionID
	}
	s.lastSeen = now
}

// ValidateAccess checks optional caller identity and initialization status.
func (s *State) ValidateAccess(clientIdentity string, requireInitialized bool, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clientIdentity != "" && clientIdentity != "" && s.clientIdentity != clientIdentity {
		return ErrIdentityMismatch
	}
	if requireInitialized && !s.initialized {
		return ErrNotInitialized
	}
	s.lastSeen = now
	return nil
}

// Initialized reports whether initialization completed for this session.
func (s *State) Initialized() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.initialized
}

// ProtocolVersion returns the session's negotiated MCP protocol version.
func (s *State) ProtocolVersion() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.protocolVersion
}

// BindTools stores a fresh per-session tool allowlist baseline from tools/list.
// Bounded to maxToolsPerSession to prevent unbounded memory growth.
func (s *State) BindTools(names []string) {
	const maxToolsPerSession = 4096
	s.mu.Lock()
	defer s.mu.Unlock()
	capHint := len(names)
	if capHint > maxToolsPerSession {
		capHint = maxToolsPerSession
	}
	inv := make(map[string]struct{}, capHint)
	for _, name := range names {
		if len(inv) >= maxToolsPerSession {
			break
		}
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			inv[trimmed] = struct{}{}
		}
	}
	s.toolInventory = inv
	s.baselineLocked = true
}

// CheckBoundTool verifies whether toolName is in this session's bound inventory.
// Returns (hasBaseline, allowed).
func (s *State) CheckBoundTool(toolName string) (bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.baselineLocked {
		return false, true
	}
	_, ok := s.toolInventory[strings.TrimSpace(toolName)]
	return true, ok
}

// RecordSignal increments session threat score and updates escalation level.
func (s *State) RecordSignal(sig SignalType, threshold float64) (escalated bool, from, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	points := 0.0
	switch sig {
	case SignalBlock, SignalChain:
		points = 3.0
	case SignalPoisoning, SignalDrift:
		points = 3.0
	case SignalWarning:
		s.cleanStreak = 0
		return false, EscalationLabel(s.escalationLevel), EscalationLabel(s.escalationLevel)
	}
	s.cleanStreak = 0
	s.threatScore += points
	oldLevel := s.escalationLevel
	if threshold > 0 && s.threatScore >= threshold {
		s.escalationLevel = min(3, int(s.threatScore/threshold))
	}
	return s.escalationLevel > oldLevel, EscalationLabel(oldLevel), EscalationLabel(s.escalationLevel)
}

// RecordClean decays session threat score on clean traffic.
func (s *State) RecordClean(decayRate float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanStreak++
	if decayRate > 0 && s.threatScore > 0 {
		s.threatScore = max(0, s.threatScore-decayRate)
	}
}

// ThreatScore returns the current threat score.
func (s *State) ThreatScore() float64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.threatScore
}

// EscalationLevel returns the current escalation level.
func (s *State) EscalationLevel() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.escalationLevel
}

// Store manages bounded, TTL-evicted isolated sessions.
type Store struct {
	mu          sync.Mutex
	sessions    map[string]*State
	maxSessions int
	ttl         time.Duration
	now         func() time.Time

	reaperMu      sync.Mutex
	reaperRunning bool
	reaperCancel  context.CancelFunc
	reaperWG      sync.WaitGroup
}

// StoreOptions configures a session Store.
type StoreOptions struct {
	MaxSessions int
	TTL         time.Duration
	Now         func() time.Time
}

// NewStore creates a bounded isolated session Store.
func NewStore(opts StoreOptions) *Store {
	maxSess := opts.MaxSessions
	if maxSess <= 0 {
		maxSess = defaultMaxSess
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Store{
		sessions:    make(map[string]*State),
		maxSessions: maxSess,
		ttl:         ttl,
		now:         now,
	}
}

// Get returns the active State for id, or (nil, false) if missing or expired.
func (st *Store) Get(id string) (*State, bool) {
	if ValidateID(id) != nil {
		return nil, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	s, ok := st.sessions[id]
	if !ok {
		return nil, false
	}
	s.mu.RLock()
	expired := st.ttl > 0 && now.Sub(s.lastSeen) > st.ttl
	s.mu.RUnlock()
	if expired {
		delete(st.sessions, id)
		return nil, false
	}
	return s, true
}

// GetOrCreate returns an existing non-expired State or allocates a new isolated State.
// Fails closed with ErrCapacity when MaxSessions is exhausted after pruning stale sessions.
func (st *Store) GetOrCreate(id string) (*State, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	st.pruneExpiredLocked(now)
	if s, ok := st.sessions[id]; ok {
		s.mu.Lock()
		s.lastSeen = now
		s.mu.Unlock()
		return s, nil
	}
	if len(st.sessions) >= st.maxSessions {
		return nil, ErrCapacity
	}
	s := &State{
		id:        id,
		createdAt: now,
		lastSeen:  now,
	}
	st.sessions[id] = s
	return s, nil
}

// Delete removes one session explicitly (e.g. HTTP DELETE or proxy shutdown).
func (st *Store) Delete(id string) {
	st.mu.Lock()
	delete(st.sessions, id)
	st.mu.Unlock()
}

// ListIDs returns active non-expired session IDs.
func (st *Store) ListIDs() []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneExpiredLocked(st.now())
	ids := make([]string, 0, len(st.sessions))
	for id := range st.sessions {
		ids = append(ids, id)
	}
	return ids
}

// Count returns active non-expired session count.
func (st *Store) Count() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneExpiredLocked(st.now())
	return len(st.sessions)
}

// PruneExpired removes expired sessions and returns the number of removed entries.
func (st *Store) PruneExpired() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.pruneExpiredLocked(st.now())
}

// StartReaper starts a single background goroutine that periodically prunes
// expired sessions until ctx is cancelled or StopReaper is called. Calling
// StartReaper while a reaper is already active is a safe no-op.
func (st *Store) StartReaper(ctx context.Context, interval time.Duration) {
	if st == nil || ctx == nil {
		return
	}
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	st.startReaperLoop(ctx, ticker.C, ticker.Stop)
}

func (st *Store) startReaperLoop(ctx context.Context, ticks <-chan time.Time, stopTick func()) {
	if st == nil || ctx == nil {
		if stopTick != nil {
			stopTick()
		}
		return
	}
	st.reaperMu.Lock()
	if st.reaperRunning {
		st.reaperMu.Unlock()
		if stopTick != nil {
			stopTick()
		}
		return
	}
	rctx, cancel := context.WithCancel(ctx)
	st.reaperRunning = true
	st.reaperCancel = cancel
	st.reaperWG.Add(1)
	st.reaperMu.Unlock()

	go func() {
		defer func() {
			if stopTick != nil {
				stopTick()
			}
			cancel()
			st.reaperMu.Lock()
			st.reaperRunning = false
			st.reaperCancel = nil
			st.reaperMu.Unlock()
			st.reaperWG.Done()
		}()
		for {
			select {
			case <-rctx.Done():
				return
			case _, ok := <-ticks:
				if !ok {
					return
				}
				st.PruneExpired()
			}
		}
	}()
}

// StopReaper cancels any active background reaper goroutine and waits for it
// to exit cleanly so shutdown never leaks goroutines.
func (st *Store) StopReaper() {
	if st == nil {
		return
	}
	st.reaperMu.Lock()
	cancel := st.reaperCancel
	st.reaperCancel = nil
	st.reaperMu.Unlock()
	if cancel != nil {
		cancel()
	}
	st.reaperWG.Wait()
}

func (st *Store) pruneExpiredLocked(now time.Time) int {
	if st.ttl <= 0 {
		return 0
	}
	removed := 0
	for id, s := range st.sessions {
		s.mu.RLock()
		expired := now.Sub(s.lastSeen) > st.ttl
		s.mu.RUnlock()
		if expired {
			delete(st.sessions, id)
			removed++
		}
	}
	return removed
}
