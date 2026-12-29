// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package approval implements Watchman's real, single-use, strictly bound
// REQUIRE_APPROVAL workflow. Approvals bind cryptographically to normalized
// (session, agent, transport, action, target, canonical_args_digest, policy_hash)
// tuples, expire on TTL, persist atomically with strict 0600 permissions when a
// state file is configured, and prevent replay or action substitution.
package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// Record statuses in the single-use approval lifecycle.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusConsumed = "consumed"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
)

const (
	maxStateFileBytes = 4 * 1024 * 1024
	maxConfirmLen     = 128
)

var (
	// ErrCapacity indicates MaxPending active/retained entries reached.
	ErrCapacity = errors.New("approval: pending approval queue at capacity")
	// ErrNotFound indicates the requested approval ID does not exist.
	ErrNotFound = errors.New("approval: request not found")
	// ErrExpired indicates the approval request exceeded its TTL.
	ErrExpired = errors.New("approval: request expired")
	// ErrReplay indicates an already consumed approval cannot be reused.
	ErrReplay = errors.New("approval: token already consumed (replay denied)")
	// ErrMismatch indicates the action context differs from the bound approval.
	ErrMismatch = errors.New("approval: binding mismatch for session/agent/action/policy")
	// ErrDenied indicates an operator explicitly rejected the request.
	ErrDenied = errors.New("approval: request denied by operator")
	// ErrSameApprover indicates dual-control requires two distinct approvers.
	ErrSameApprover = errors.New("approval: dual-control requires a second distinct approver")
	// ErrStateIntegrity indicates persisted approval state failed HMAC integrity verification.
	ErrStateIntegrity = errors.New("approval: persisted state failed integrity check")
)

const minStateHMACKeyBytes = 32

// Binding identifies the exact security-bound action requiring authorization.
type Binding struct {
	SessionID  string `json:"session_id,omitempty"`
	AgentID    string `json:"agent_id,omitempty"`
	Transport  string `json:"transport"`
	Action     string `json:"action"`
	Target     string `json:"target,omitempty"`
	ArgsDigest string `json:"args_digest,omitempty"`
	PolicyHash string `json:"policy_hash,omitempty"`
}

// Record persists one unique single-use approval item without storing raw secrets.
type Record struct {
	ID              string    `json:"id"`
	ConfirmCode     string    `json:"confirm_code"`
	Status          string    `json:"status"`
	Binding         Binding   `json:"binding"`
	BindingDigest   string    `json:"binding_digest"`
	Reason          string    `json:"reason,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	Approver        string    `json:"approver,omitempty"`
	SecondApprover  string    `json:"second_approver,omitempty"`
	DecisionNote    string    `json:"decision_note,omitempty"`
	DecidedAt       time.Time `json:"decided_at,omitempty"`
	SecondDecidedAt time.Time `json:"second_decided_at,omitempty"`
	ConsumedAt      time.Time `json:"consumed_at,omitempty"`
}

// Outcome represents the result of EvaluateAndConsume.
type Outcome struct {
	Approved   bool
	Record     Record
	ReasonCode blockreason.Reason
	Summary    string
}

// Options configures the approval Manager.
type Options struct {
	Audit        *audit.Logger
	Evidence     decision.EvidenceRecorder
	Now          func() time.Time
	StateHMACKey []byte
}

// Manager manages unique bounded single-use approval requests and resolutions.
type Manager struct {
	mu                 sync.Mutex
	cfg                config.Approvals
	records            map[string]*Record
	stateFile          string
	hmacKey            []byte
	requireDualControl bool
	requirePolicyMatch bool
	ttl                time.Duration
	maxPending         int
	audit              *audit.Logger
	evidence           decision.EvidenceRecorder
	now                func() time.Time
}

type persistedState struct {
	Version int       `json:"version"`
	Records []*Record `json:"records"`
	MAC     string    `json:"mac,omitempty"`
}

// CanonicalPayloadDigest produces a deterministic SHA-256 hex digest over payload.
// Valid JSON objects/arrays are decoded via jsonscan-safe parsing and canonicalized
// so harmless JSON whitespace or key order differences map to the same digest, while
// any semantic argument or value mutation changes the digest.
func CanonicalPayloadDigest(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&v); err == nil {
		if canon, err := json.Marshal(v); err == nil {
			sum := sha256.Sum256(canon)
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256(trimmed)
	return hex.EncodeToString(sum[:])
}

// ComputeBindingDigest returns the length-delimited SHA-256 hex digest over b.
func ComputeBindingDigest(b Binding, includePolicy bool) string {
	h := sha256.New()
	writeField := func(label, val string) {
		var lenBuf [4]byte
		norm := strings.TrimSpace(val)
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(label)))
		h.Write(lenBuf[:])
		h.Write([]byte(label))
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(norm)))
		h.Write(lenBuf[:])
		h.Write([]byte(norm))
	}
	h.Write([]byte("watchman-approval-binding-v1"))
	writeField("session", b.SessionID)
	writeField("agent", b.AgentID)
	writeField("transport", strings.ToLower(b.Transport))
	writeField("action", strings.TrimSpace(b.Action))
	writeField("target", strings.TrimSpace(b.Target))
	writeField("args", strings.ToLower(b.ArgsDigest))
	if includePolicy {
		writeField("policy", strings.ToLower(b.PolicyHash))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// New constructs an approval Manager and loads an existing 0600 state file if present.
func New(cfg config.Approvals, opts Options) (*Manager, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	ttl := time.Duration(cfg.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	maxPending := cfg.MaxPending
	if maxPending <= 0 {
		maxPending = 256
	}
	reqPolicy := cfg.RequirePolicyMatch == nil || *cfg.RequirePolicyMatch

	var hmacKey []byte
	if len(opts.StateHMACKey) > 0 {
		if len(opts.StateHMACKey) < minStateHMACKeyBytes {
			return nil, fmt.Errorf("approval: StateHMACKey must be at least %d bytes", minStateHMACKeyBytes)
		}
		hmacKey = append([]byte(nil), opts.StateHMACKey...)
	} else if kf := strings.TrimSpace(cfg.StateHMACKeyFile); kf != "" {
		rawKey, err := securefile.Read(kf, securefile.Options{
			MaxBytes:        4096,
			DisallowedPerms: securefile.DisallowGroupOrWorldAccess,
			RejectSymlink:   true,
		})
		if err != nil {
			return nil, fmt.Errorf("approval: reading state_hmac_key_file %q: %w", kf, err)
		}
		trimmedKey := bytes.TrimSpace(rawKey)
		if len(trimmedKey) < minStateHMACKeyBytes {
			return nil, fmt.Errorf("approval: state_hmac_key_file %q must contain at least %d bytes", kf, minStateHMACKeyBytes)
		}
		hmacKey = trimmedKey
	}

	m := &Manager{
		cfg:                cfg,
		records:            make(map[string]*Record),
		stateFile:          strings.TrimSpace(cfg.StateFile),
		hmacKey:            hmacKey,
		requireDualControl: cfg.RequireDualControl,
		requirePolicyMatch: reqPolicy,
		ttl:                ttl,
		maxPending:         maxPending,
		audit:              opts.Audit,
		evidence:           opts.Evidence,
		now:                now,
	}
	if m.stateFile != "" {
		if err := m.loadFromDiskLocked(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// UpdateConfig applies operational approval settings from a validated reload
// candidate. It refuses to disable policy binding or move the state file on a
// live reload. When the policy hash changed, every pending or approved grant is
// invalidated and durably expired before the caller swaps the active policy.
func (m *Manager) UpdateConfig(cfg config.Approvals, policyChanged bool, newPolicyHash, reason string) error {
	if m == nil {
		return nil
	}
	newStateFile := strings.TrimSpace(cfg.StateFile)
	if cfg.TTLSeconds <= 0 || cfg.TTLSeconds > 86400 {
		return fmt.Errorf("approvals.ttl_seconds must be in 1..86400")
	}
	if cfg.MaxPending <= 0 || cfg.MaxPending > 10000 {
		return fmt.Errorf("approvals.max_pending must be in 1..10000")
	}
	newRequirePolicy := cfg.RequirePolicyMatch == nil || *cfg.RequirePolicyMatch
	m.mu.Lock()
	if newStateFile != m.stateFile {
		m.mu.Unlock()
		return fmt.Errorf("approvals.state_file cannot change during live reload")
	}
	if m.requirePolicyMatch && !newRequirePolicy {
		m.mu.Unlock()
		return fmt.Errorf("approvals.require_policy_match cannot be disabled during live reload")
	}
	m.cfg = cfg
	m.ttl = time.Duration(cfg.TTLSeconds) * time.Second
	m.maxPending = cfg.MaxPending
	m.requirePolicyMatch = newRequirePolicy

	if !policyChanged {
		m.mu.Unlock()
		return nil
	}

	type rollback struct {
		rec    *Record
		status string
	}
	var changed []rollback
	for _, rec := range m.records {
		if rec.Status == StatusPending || rec.Status == StatusApproved {
			changed = append(changed, rollback{rec: rec, status: rec.Status})
			rec.Status = StatusExpired
		}
	}
	if len(changed) > 0 {
		if err := m.saveToDiskLocked(); err != nil {
			for _, rb := range changed {
				rb.rec.Status = rb.status
			}
			m.mu.Unlock()
			return fmt.Errorf("persist approval invalidation: %w", err)
		}
	}
	count := len(changed)
	m.mu.Unlock()

	if count > 0 {
		rec := Record{
			Status:  StatusExpired,
			Binding: Binding{Transport: "approval", PolicyHash: newPolicyHash},
		}
		msg := fmt.Sprintf("invalidated %d pending approval(s) after policy update new_policy_hash=%s reason=%s", count, redact.SanitizeLogString(newPolicyHash), redact.SanitizeLogString(reason))
		m.logAudit("approval_policy_invalidated", rec, decision.VerdictAllow, msg)
	}
	return nil
}

// EvaluateAndConsume checks whether a single-use approval grants the bound action.
// If approvalID is present, it strictly validates ID, expiration, binding digest,
// non-replay status, and atomically marks the approval Consumed once.
// If omitted, it checks for an explicit unconsumed StatusApproved grant matching
// the exact BindingDigest, otherwise creating or returning a pending approval ID.
func (m *Manager) EvaluateAndConsume(b Binding, approvalID, reasonSummary string) (Outcome, error) {
	if m == nil {
		return Outcome{ReasonCode: blockreason.ApprovalRequired, Summary: "approval manager unavailable"}, ErrMismatch
	}
	now := m.now().UTC()
	digest := ComputeBindingDigest(b, m.requirePolicyMatch)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stateFile != "" {
		if err := m.loadFromDiskLocked(); err != nil {
			return Outcome{ReasonCode: blockreason.InternalError, Summary: "failed loading approval state"}, err
		}
	}
	m.pruneTerminalLocked(now)

	id := strings.TrimSpace(approvalID)
	if id != "" {
		rec, ok := m.records[id]
		if !ok {
			m.logAudit("approval_missing", Record{ID: id, Binding: b}, decision.VerdictRequireApproval, "presented unknown approval ID")
			return Outcome{ReasonCode: blockreason.ApprovalRequired, Summary: "unknown approval ID"}, ErrNotFound
		}
		if rec.Status == StatusConsumed {
			m.logAudit("approval_replay_denied", *rec, decision.VerdictBlock, "rejected replay of consumed approval")
			return Outcome{Record: cloneRecord(rec), ReasonCode: blockreason.ApprovalReplay, Summary: "approval token already consumed (replay denied)"}, ErrReplay
		}
		if rec.Status == StatusDenied {
			return Outcome{Record: cloneRecord(rec), ReasonCode: blockreason.ApprovalRequired, Summary: "approval request was denied by operator"}, ErrDenied
		}
		if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
			rec.Status = StatusExpired
			_ = m.saveToDiskLocked()
			m.logAudit("approval_expired", *rec, decision.VerdictBlock, "approval expired before execution")
			return Outcome{Record: cloneRecord(rec), ReasonCode: blockreason.ApprovalExpired, Summary: "approval request expired"}, ErrExpired
		}
		if rec.BindingDigest != digest {
			m.logAudit("approval_mismatch", *rec, decision.VerdictBlock, "approval binding mismatch")
			return Outcome{Record: cloneRecord(rec), ReasonCode: blockreason.ApprovalMismatch, Summary: "approval does not match session/agent/action/policy"}, ErrMismatch
		}
		if rec.Status != StatusApproved {
			return Outcome{Record: cloneRecord(rec), ReasonCode: blockreason.ApprovalRequired, Summary: fmt.Sprintf("approval %s is still %s", rec.ID, rec.Status)}, nil
		}

		// Atomic single-use consumption with rollback on persistence failure.
		prev := *rec
		rec.Status = StatusConsumed
		rec.ConsumedAt = now
		if err := m.saveToDiskLocked(); err != nil {
			*rec = prev
			return Outcome{ReasonCode: blockreason.InternalError, Summary: "failed persisting consumed approval"}, err
		}
		m.logAudit("approval_consumed", *rec, decision.VerdictAllow, "single-use approval authorized action")
		return Outcome{Approved: true, Record: cloneRecord(rec)}, nil
	}

	// No explicit approval ID presented: check for an explicit pre-granted single-use
	// approval bound identically to digest (e.g. stdio retry after CLI approve grant).
	for _, rec := range m.records {
		if rec.BindingDigest == digest && rec.Status == StatusApproved {
			if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
				rec.Status = StatusExpired
				continue
			}
			prev := *rec
			rec.Status = StatusConsumed
			rec.ConsumedAt = now
			if err := m.saveToDiskLocked(); err != nil {
				*rec = prev
				return Outcome{ReasonCode: blockreason.InternalError, Summary: "failed persisting consumed approval"}, err
			}
			m.logAudit("approval_consumed", *rec, decision.VerdictAllow, "bound approval authorized action")
			return Outcome{Approved: true, Record: cloneRecord(rec)}, nil
		}
	}

	// Check idempotent existing pending request with exact binding digest.
	for _, rec := range m.records {
		if rec.BindingDigest == digest && rec.Status == StatusPending && now.Before(rec.ExpiresAt) {
			return Outcome{
				Record:     cloneRecord(rec),
				ReasonCode: blockreason.ApprovalRequired,
				Summary:    fmt.Sprintf("approval required (%s)", rec.ID),
			}, nil
		}
	}

	// Enforce bounded queue capacity (fail closed).
	activeCount := 0
	for _, rec := range m.records {
		if rec.Status == StatusPending || rec.Status == StatusApproved {
			activeCount++
		}
	}
	if activeCount >= m.maxPending {
		return Outcome{ReasonCode: blockreason.ApprovalRequired, Summary: "approval queue capacity reached"}, ErrCapacity
	}

	newID, code, err := generateApprovalTokens()
	if err != nil {
		return Outcome{ReasonCode: blockreason.InternalError, Summary: "failed generating approval ID"}, err
	}
	sanitizedTarget := b.Target
	if sanitizedTarget != "" && strings.Contains(sanitizedTarget, "://") {
		sanitizedTarget = redact.URL(sanitizedTarget)
	} else {
		sanitizedTarget = redact.SanitizeLogString(sanitizedTarget)
	}
	bCopy := b
	bCopy.Target = sanitizedTarget

	rec := &Record{
		ID:            newID,
		ConfirmCode:   code,
		Status:        StatusPending,
		Binding:       bCopy,
		BindingDigest: digest,
		Reason:        redact.SanitizeLogString(reasonSummary),
		CreatedAt:     now,
		ExpiresAt:     now.Add(m.ttl),
	}
	m.records[rec.ID] = rec
	if err := m.saveToDiskLocked(); err != nil {
		delete(m.records, rec.ID)
		return Outcome{ReasonCode: blockreason.InternalError, Summary: "failed persisting approval request"}, err
	}
	m.logAudit("approval_requested", *rec, decision.VerdictRequireApproval, rec.Reason)
	return Outcome{
		Record:     cloneRecord(rec),
		ReasonCode: blockreason.ApprovalRequired,
		Summary:    fmt.Sprintf("approval required (%s)", rec.ID),
	}, nil
}

// Grant approves a pending request id with explicit approver attribution and reason.
func (m *Manager) Grant(approvalID, approver, reason string) (Record, error) {
	if m == nil {
		return Record{}, ErrNotFound
	}
	actor := strings.TrimSpace(approver)
	if actor == "" {
		return Record{}, errors.New("approval: approver identity is required")
	}
	id := strings.TrimSpace(approvalID)
	now := m.now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stateFile != "" {
		if err := m.loadFromDiskLocked(); err != nil {
			return Record{}, err
		}
	}
	rec, ok := m.records[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	if rec.Status == StatusConsumed {
		return cloneRecord(rec), ErrReplay
	}
	if rec.Status == StatusDenied {
		return cloneRecord(rec), ErrDenied
	}
	if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
		rec.Status = StatusExpired
		_ = m.saveToDiskLocked()
		return cloneRecord(rec), ErrExpired
	}
	if rec.Status != StatusPending && rec.Status != StatusApproved {
		return cloneRecord(rec), fmt.Errorf("approval: cannot grant request in status %q", rec.Status)
	}

	prev := *rec
	if m.requireDualControl {
		if rec.Approver == "" {
			// Record first approval; keep pending until a second distinct approver signs.
			rec.Status = StatusPending
			rec.Approver = redact.SanitizeLogString(actor)
			rec.DecisionNote = redact.SanitizeLogString(reason)
			rec.DecidedAt = now
			if err := m.saveToDiskLocked(); err != nil {
				*rec = prev
				return Record{}, err
			}
			m.logAudit("approval_first_granted", *rec, decision.VerdictRequireApproval, fmt.Sprintf("first approval by %s (awaiting second distinct approver)", rec.Approver))
			return cloneRecord(rec), nil
		}
		if strings.EqualFold(rec.Approver, redact.SanitizeLogString(actor)) {
			return cloneRecord(rec), ErrSameApprover
		}
		rec.Status = StatusApproved
		rec.SecondApprover = redact.SanitizeLogString(actor)
		rec.SecondDecidedAt = now
		if note := redact.SanitizeLogString(reason); note != "" {
			if rec.DecisionNote != "" {
				rec.DecisionNote = rec.DecisionNote + " | " + note
			} else {
				rec.DecisionNote = note
			}
		}
		if err := m.saveToDiskLocked(); err != nil {
			*rec = prev
			return Record{}, err
		}
		m.logAudit("approval_granted", *rec, decision.VerdictAllow, fmt.Sprintf("dual-control approved by %s and %s", rec.Approver, rec.SecondApprover))
		return cloneRecord(rec), nil
	}

	rec.Status = StatusApproved
	rec.Approver = redact.SanitizeLogString(actor)
	rec.DecisionNote = redact.SanitizeLogString(reason)
	rec.DecidedAt = now
	if err := m.saveToDiskLocked(); err != nil {
		*rec = prev
		return Record{}, err
	}
	m.logAudit("approval_granted", *rec, decision.VerdictAllow, fmt.Sprintf("approved by %s", rec.Approver))
	return cloneRecord(rec), nil
}

// Deny permanently rejects approval request id and records actor/reason.
func (m *Manager) Deny(approvalID, approver, reason string) (Record, error) {
	if m == nil {
		return Record{}, ErrNotFound
	}
	actor := strings.TrimSpace(approver)
	if actor == "" {
		return Record{}, errors.New("approval: approver identity is required")
	}
	id := strings.TrimSpace(approvalID)
	now := m.now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stateFile != "" {
		if err := m.loadFromDiskLocked(); err != nil {
			return Record{}, err
		}
	}
	rec, ok := m.records[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	if rec.Status == StatusConsumed {
		return cloneRecord(rec), ErrReplay
	}
	if rec.Status == StatusDenied {
		return cloneRecord(rec), ErrDenied
	}
	if rec.Status == StatusExpired || (!rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt)) {
		rec.Status = StatusExpired
		_ = m.saveToDiskLocked()
		return cloneRecord(rec), ErrExpired
	}
	prev := *rec
	rec.Status = StatusDenied
	rec.Approver = redact.SanitizeLogString(actor)
	rec.DecisionNote = redact.SanitizeLogString(reason)
	rec.DecidedAt = now
	if err := m.saveToDiskLocked(); err != nil {
		*rec = prev
		return Record{}, err
	}
	m.logAudit("approval_denied", *rec, decision.VerdictBlock, fmt.Sprintf("denied by %s: %s", rec.Approver, rec.DecisionNote))
	return cloneRecord(rec), nil
}

// Get returns a defensive copy of one approval record by ID.
func (m *Manager) Get(approvalID string) (Record, bool) {
	if m == nil {
		return Record{}, false
	}
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stateFile != "" {
		if err := m.loadFromDiskLocked(); err != nil {
			return Record{}, false
		}
	}
	m.pruneTerminalLocked(now)
	rec, ok := m.records[strings.TrimSpace(approvalID)]
	if !ok {
		return Record{}, false
	}
	return cloneRecord(rec), true
}

// List returns approval records optionally filtered by status, sorted newest first.
func (m *Manager) List(statusFilter string) []Record {
	if m == nil {
		return nil
	}
	now := m.now().UTC()
	filter := strings.ToLower(strings.TrimSpace(statusFilter))

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stateFile != "" {
		if err := m.loadFromDiskLocked(); err != nil {
			return nil
		}
	}
	m.pruneTerminalLocked(now)

	out := make([]Record, 0, len(m.records))
	for _, rec := range m.records {
		if filter != "" && rec.Status != filter {
			continue
		}
		out = append(out, cloneRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (m *Manager) pruneTerminalLocked(now time.Time) {
	for _, rec := range m.records {
		if (rec.Status == StatusPending || rec.Status == StatusApproved) && !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
			rec.Status = StatusExpired
		}
	}
	// Keep recent terminal entries up to maxPending*2 total records to preserve replay protection,
	// pruning only oldest expired/denied entries when exceeding retention ceiling.
	maxTotal := m.maxPending * 2
	if len(m.records) <= maxTotal {
		return
	}
	var terminal []*Record
	for _, rec := range m.records {
		if rec.Status == StatusExpired || rec.Status == StatusConsumed || rec.Status == StatusDenied {
			terminal = append(terminal, rec)
		}
	}
	sort.Slice(terminal, func(i, j int) bool {
		return terminal[i].CreatedAt.Before(terminal[j].CreatedAt)
	})
	for _, r := range terminal {
		if len(m.records) <= maxTotal {
			break
		}
		delete(m.records, r.ID)
	}
}

func (m *Manager) loadFromDiskLocked() error {
	if m.stateFile == "" {
		return nil
	}
	raw, err := securefile.Read(m.stateFile, securefile.Options{
		MaxBytes:        maxStateFileBytes,
		DisallowedPerms: securefile.DisallowGroupOrWorldAccess,
		RejectSymlink:   true,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("approval load state %q: %w", m.stateFile, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var st persistedState
	if err := jsonscan.DecodeStrict(raw, &st); err != nil {
		return fmt.Errorf("approval state %q invalid JSON: %w", m.stateFile, err)
	}
	if len(m.hmacKey) > 0 {
		if st.Version != 2 || strings.TrimSpace(st.MAC) == "" {
			return fmt.Errorf("%w: unsigned or unexpected version %d in %q", ErrStateIntegrity, st.Version, m.stateFile)
		}
		gotMAC, err := hex.DecodeString(strings.TrimSpace(st.MAC))
		if err != nil {
			return fmt.Errorf("%w: invalid MAC encoding in %q", ErrStateIntegrity, m.stateFile)
		}
		wantMAC, err := computeStateMAC(m.hmacKey, st.Records)
		if err != nil || !hmac.Equal(gotMAC, wantMAC) {
			return fmt.Errorf("%w: MAC mismatch in %q", ErrStateIntegrity, m.stateFile)
		}
	}
	m.records = make(map[string]*Record, len(st.Records))
	for _, r := range st.Records {
		if r != nil && r.ID != "" {
			cp := *r
			m.records[cp.ID] = &cp
		}
	}
	return nil
}

func (m *Manager) saveToDiskLocked() error {
	if m.stateFile == "" {
		return nil
	}
	recs := make([]*Record, 0, len(m.records))
	for _, r := range m.records {
		cp := cloneRecord(r)
		recs = append(recs, &cp)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].ID < recs[j].ID })
	st := persistedState{Version: 1, Records: recs}
	if len(m.hmacKey) > 0 {
		mac, err := computeStateMAC(m.hmacKey, recs)
		if err != nil {
			return err
		}
		st.Version = 2
		st.MAC = hex.EncodeToString(mac)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(m.stateFile, append(data, '\n'), 0o600)
}

func computeStateMAC(key []byte, recs []*Record) ([]byte, error) {
	sorted := make([]*Record, len(recs))
	copy(sorted, recs)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i] == nil {
			return true
		}
		if sorted[j] == nil {
			return false
		}
		return sorted[i].ID < sorted[j].ID
	})
	payload, err := json.Marshal(sorted)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte("watchman-approval-state-v2\x00"))
	h.Write(payload)
	return h.Sum(nil), nil
}

func generateApprovalTokens() (id, code string, err error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("generate approval entropy: %w", err)
	}
	id = "apv_" + hex.EncodeToString(raw[:12])
	code = hex.EncodeToString(raw[12:16])
	return id, code, nil
}

func cloneRecord(r *Record) Record {
	if r == nil {
		return Record{}
	}
	cp := *r
	return cp
}

func (m *Manager) logAudit(evType string, rec Record, verdict decision.Verdict, summary string) {
	if m == nil {
		return
	}
	msg := fmt.Sprintf("status=%s approver=%s %s", rec.Status, redact.SanitizeLogString(rec.Approver), redact.SanitizeLogString(summary))
	if m.audit != nil {
		m.audit.Log(audit.Event{
			Type:       evType,
			Transport:  rec.Binding.Transport,
			Verdict:    verdict,
			Layer:      "approval",
			ReasonCode: blockreason.ApprovalRequired,
			Method:     rec.Binding.Action,
			Target:     rec.Binding.Target,
			SessionID:  rec.Binding.SessionID,
			AgentID:    rec.Binding.AgentID,
			ApprovalID: rec.ID,
			Message:    msg,
		})
	}
	if m.evidence != nil {
		dec := decision.Decision{
			Verdict:    verdict,
			Allowed:    verdict == decision.VerdictAllow || verdict == decision.VerdictWarn,
			Layer:      "approval",
			ReasonCode: blockreason.ApprovalRequired,
			Summary:    msg,
			Transport:  firstNonEmptyApproval(rec.Binding.Transport, "approval"),
			SessionID:  rec.Binding.SessionID,
			PolicyHash: rec.Binding.PolicyHash,
			Metadata: map[string]string{
				decision.MetaAgentID:    rec.Binding.AgentID,
				decision.MetaApprovalID: rec.ID,
				decision.MetaApprover:   rec.Approver,
				decision.MetaArgsDigest: rec.Binding.ArgsDigest,
			},
		}
		_ = m.evidence.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: evType,
			Category:  "approval_lifecycle",
			Operation: firstNonEmptyApproval(rec.Binding.Action, evType),
			Target:    rec.Binding.Target,
			RequestID: rec.ID,
			Decision:  dec,
		})
	}
}

func firstNonEmptyApproval(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
