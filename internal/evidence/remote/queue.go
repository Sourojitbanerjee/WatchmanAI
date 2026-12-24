// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/secperm"
)

// Queue states persisted on disk.
const (
	statePending   = "pending"
	stateDelivered = "delivered"
	stateFailed    = "failed"

	queueSchemaVersion = 1
)

// ErrCorruptQueue reports an unreadable or structurally invalid queue entry. It
// is never repaired silently.
var ErrCorruptQueue = fmt.Errorf("evidence queue: corrupt or tampered queue entry")

// QueueItem is one persisted delivery attempt record.
type QueueItem struct {
	SchemaVersion  int         `json:"schema_version"`
	SinkID         string      `json:"sink_id"`
	IdempotencyKey string      `json:"idempotency_key"`
	RecordDigest   string      `json:"record_digest"`
	Status         string      `json:"status"`
	Attempts       int         `json:"attempts"`
	NextAttemptAt  string      `json:"next_attempt_at,omitempty"`
	CreatedAt      string      `json:"created_at"`
	UpdatedAt      string      `json:"updated_at"`
	LastError      string      `json:"last_error,omitempty"`
	Verified       bool        `json:"verified,omitempty"`
	Ack            *sink.Ack   `json:"ack,omitempty"`
	Record         sink.Record `json:"record"`
}

// QueueStats summarizes one sink's persisted delivery queue.
type QueueStats struct {
	SinkID        string `json:"sink_id"`
	Pending       int    `json:"pending"`
	Delivered     int    `json:"delivered"`
	Failed        int    `json:"failed"`
	MaxDepth      int    `json:"max_depth"`
	OldestPending string `json:"oldest_pending,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	LastErrorAt   string `json:"last_error_at,omitempty"`
}

// Queue is a bounded, persistent, per-sink delivery queue.
type Queue struct {
	mu       sync.Mutex
	root     string
	sinkID   string
	maxDepth int
	now      func() time.Time
}

// NewQueue opens or creates the persistent queue directories for sinkID.
func NewQueue(baseDir, sinkID string, maxDepth int) (*Queue, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, fmt.Errorf("evidence queue: queue directory is required")
	}
	id := strings.TrimSpace(sinkID)
	if id == "" {
		return nil, fmt.Errorf("evidence queue: sink id is required")
	}
	if maxDepth < 0 {
		return nil, fmt.Errorf("evidence queue: max depth must be >= 0")
	}
	root := filepath.Join(filepath.Clean(baseDir), safeSinkDir(id))
	q := &Queue{root: root, sinkID: id, maxDepth: maxDepth, now: time.Now}
	for _, sub := range []string{"", statePending, stateDelivered, stateFailed} {
		dir := root
		if sub != "" {
			dir = filepath.Join(root, sub)
		}
		if err := ensureQueueDir(dir); err != nil {
			return nil, err
		}
	}
	return q, nil
}

// Root returns the queue directory for this sink.
func (q *Queue) Root() string { return q.root }

// SinkID returns the sink identifier bound to this queue.
func (q *Queue) SinkID() string { return q.sinkID }

func safeSinkDir(id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(id) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	sum := sha256.Sum256([]byte(id))
	return b.String() + "-" + hex.EncodeToString(sum[:4])
}

func ensureQueueDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("evidence queue: %q must be a real directory", dir)
		}
		if secperm.TooPermissive(info.Mode().Perm(), 0o077) {
			return fmt.Errorf("evidence queue: %q has insecure permissions %04o (want 0700)", dir, info.Mode().Perm())
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("evidence queue: %q changed during creation", dir)
	}
	return nil
}

func (q *Queue) pathFor(state, key string) string {
	return filepath.Join(q.root, state, key+".json")
}

// Enqueue persists rec as pending. A record with the same idempotency key in
// any state is not duplicated.
func (q *Queue) Enqueue(rec sink.Record) (string, error) {
	if err := rec.Validate(); err != nil {
		return "", err
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	key := rec.IdempotencyKey(q.sinkID)
	for _, state := range []string{statePending, stateDelivered, stateFailed} {
		if _, err := os.Lstat(q.pathFor(state, key)); err == nil {
			if state == statePending {
				return key, nil
			}
			return key, fmt.Errorf("%w: record %s already %s", sink.ErrDuplicate, rec.ReceiptHash, state)
		}
	}
	pending, err := q.countLocked(statePending)
	if err != nil {
		return "", err
	}
	if q.maxDepth > 0 && pending >= q.maxDepth {
		return key, fmt.Errorf("%w: %d pending records", sink.ErrQueueFull, pending)
	}
	digest, err := rec.Digest()
	if err != nil {
		return "", err
	}
	now := q.now().UTC().Format(time.RFC3339Nano)
	item := QueueItem{
		SchemaVersion:  queueSchemaVersion,
		SinkID:         q.sinkID,
		IdempotencyKey: key,
		RecordDigest:   digest,
		Status:         statePending,
		CreatedAt:      now,
		UpdatedAt:      now,
		Record:         rec,
	}
	if err := q.writeLocked(statePending, item); err != nil {
		return "", err
	}
	return key, nil
}

// Pending returns every pending item in creation order.
func (q *Queue) Pending() ([]QueueItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.listLocked(statePending)
}

// Due returns pending items whose next attempt time has arrived.
func (q *Queue) Due(now time.Time) ([]QueueItem, error) {
	items, err := q.Pending()
	if err != nil {
		return nil, err
	}
	var due []QueueItem
	for _, item := range items {
		if item.NextAttemptAt == "" {
			due = append(due, item)
			continue
		}
		ts, perr := time.Parse(time.RFC3339Nano, item.NextAttemptAt)
		if perr != nil {
			return nil, fmt.Errorf("%w: %s: invalid next_attempt_at", ErrCorruptQueue, item.IdempotencyKey)
		}
		if !ts.After(now) {
			due = append(due, item)
		}
	}
	return due, nil
}

// RecordAttempt persists a failed attempt and its next permitted attempt time.
func (q *Queue) RecordAttempt(item QueueItem, next time.Time, errMsg string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	item.Attempts++
	item.UpdatedAt = q.now().UTC().Format(time.RFC3339Nano)
	item.NextAttemptAt = next.UTC().Format(time.RFC3339Nano)
	item.LastError = truncateError(errMsg)
	item.Status = statePending
	return q.writeLocked(statePending, item)
}

// MarkDelivered moves item to the delivered state and records its acknowledgement.
func (q *Queue) MarkDelivered(item QueueItem, ack sink.Ack) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	item.Status = stateDelivered
	item.UpdatedAt = q.now().UTC().Format(time.RFC3339Nano)
	item.LastError = ""
	item.Verified = ack.Verified
	item.Ack = &ack
	if err := q.writeLocked(stateDelivered, item); err != nil {
		return err
	}
	q.pruneLocked(stateDelivered, q.maxDepth)
	return q.removeLocked(statePending, item.IdempotencyKey)
}

// MarkFailed moves item to the failed state after retry exhaustion.
func (q *Queue) MarkFailed(item QueueItem, reason string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	item.Status = stateFailed
	item.UpdatedAt = q.now().UTC().Format(time.RFC3339Nano)
	item.LastError = truncateError(reason)
	if err := q.writeLocked(stateFailed, item); err != nil {
		return err
	}
	q.pruneLocked(stateFailed, q.maxDepth)
	return q.removeLocked(statePending, item.IdempotencyKey)
}

// HasRecord reports the persisted state (pending, delivered, failed) of rec's
// idempotency key, or an empty string when it is absent.
func (q *Queue) HasRecord(rec sink.Record) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	key := rec.IdempotencyKey(q.sinkID)
	for _, state := range []string{statePending, stateDelivered, stateFailed} {
		if _, err := os.Lstat(q.pathFor(state, key)); err == nil {
			return state
		}
	}
	return ""
}

// RecordDelivered persists a synchronously delivered record without ever
// creating a pending entry, so background workers cannot race the same record.
func (q *Queue) RecordDelivered(rec sink.Record, ack sink.Ack) error {
	item, err := q.outcomeItem(rec, stateDelivered, "", ack)
	if err != nil {
		return err
	}
	if err := q.writeLocked(stateDelivered, item); err != nil {
		return err
	}
	q.pruneLocked(stateDelivered, q.maxDepth)
	return nil
}

// RecordFailed persists a synchronously failed delivery without creating a
// pending entry.
func (q *Queue) RecordFailed(rec sink.Record, reason string) error {
	item, err := q.outcomeItem(rec, stateFailed, reason, sink.Ack{})
	if err != nil {
		return err
	}
	if err := q.writeLocked(stateFailed, item); err != nil {
		return err
	}
	q.pruneLocked(stateFailed, q.maxDepth)
	return nil
}

func (q *Queue) outcomeItem(rec sink.Record, state, reason string, ack sink.Ack) (QueueItem, error) {
	if err := rec.Validate(); err != nil {
		return QueueItem{}, err
	}
	digest, err := rec.Digest()
	if err != nil {
		return QueueItem{}, err
	}
	now := q.now().UTC().Format(time.RFC3339Nano)
	item := QueueItem{
		SchemaVersion:  queueSchemaVersion,
		SinkID:         q.sinkID,
		IdempotencyKey: rec.IdempotencyKey(q.sinkID),
		RecordDigest:   digest,
		Status:         state,
		CreatedAt:      now,
		UpdatedAt:      now,
		Record:         rec,
	}
	if state == stateFailed {
		item.LastError = truncateError(reason)
	} else {
		item.Verified = ack.Verified
		item.Ack = &ack
	}
	return item, nil
}

// Stats returns queue depth counters without mutating state.
func (q *Queue) Stats() (QueueStats, error) {
	items, err := q.Pending()
	if err != nil {
		return QueueStats{}, err
	}
	delivered, err := q.count(stateDelivered)
	if err != nil {
		return QueueStats{}, err
	}
	failed, err := q.count(stateFailed)
	if err != nil {
		return QueueStats{}, err
	}
	stats := QueueStats{
		SinkID:    q.sinkID,
		Pending:   len(items),
		Delivered: delivered,
		Failed:    failed,
		MaxDepth:  q.maxDepth,
	}
	if len(items) > 0 {
		stats.OldestPending = items[0].CreatedAt
	}
	if failed > 0 {
		failedItems, ferr := q.list(stateFailed)
		if ferr == nil && len(failedItems) > 0 {
			last := failedItems[len(failedItems)-1]
			stats.LastError = last.LastError
			stats.LastErrorAt = last.UpdatedAt
		}
	}
	return stats, nil
}

// PeekQueue reads queue statistics without creating or modifying directories.
func PeekQueue(baseDir, sinkID string, maxDepth int) (QueueStats, error) {
	root := filepath.Join(filepath.Clean(baseDir), safeSinkDir(sinkID))
	q := &Queue{root: root, sinkID: sinkID, maxDepth: maxDepth, now: time.Now}
	stats := QueueStats{SinkID: sinkID, MaxDepth: maxDepth}
	if _, err := os.Lstat(root); os.IsNotExist(err) {
		return stats, nil
	}
	for _, state := range []string{statePending, stateDelivered, stateFailed} {
		if _, err := os.Lstat(filepath.Join(root, state)); os.IsNotExist(err) {
			continue
		}
		n, err := q.count(state)
		if err != nil {
			return QueueStats{}, err
		}
		switch state {
		case statePending:
			stats.Pending = n
		case stateDelivered:
			stats.Delivered = n
		case stateFailed:
			stats.Failed = n
		}
	}
	if stats.Pending > 0 {
		items, err := q.list(statePending)
		if err != nil {
			return QueueStats{}, err
		}
		if len(items) > 0 {
			stats.OldestPending = items[0].CreatedAt
		}
	}
	if stats.Failed > 0 {
		items, err := q.list(stateFailed)
		if err != nil {
			return QueueStats{}, err
		}
		if len(items) > 0 {
			last := items[len(items)-1]
			stats.LastError = last.LastError
			stats.LastErrorAt = last.UpdatedAt
		}
	}
	return stats, nil
}

// Delivered returns delivered items up to limit, newest last.
func (q *Queue) Delivered(limit int) ([]QueueItem, error) {
	items, err := q.list(stateDelivered)
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(items) > limit {
		items = items[len(items)-limit:]
	}
	return items, nil
}

// Failed returns failed items up to limit, newest last.
func (q *Queue) Failed(limit int) ([]QueueItem, error) {
	items, err := q.list(stateFailed)
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(items) > limit {
		items = items[len(items)-limit:]
	}
	return items, nil
}

// GetPending loads one pending item by idempotency key.
func (q *Queue) GetPending(key string) (QueueItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	raw, err := os.ReadFile(q.pathFor(statePending, key))
	if err != nil {
		return QueueItem{}, err
	}
	var item QueueItem
	if derr := jsonscan.DecodeStrict(raw, &item); derr != nil {
		return QueueItem{}, fmt.Errorf("%w: %s: %v", ErrCorruptQueue, key, derr)
	}
	if item.SchemaVersion != queueSchemaVersion || item.SinkID != q.sinkID || item.IdempotencyKey != key {
		return QueueItem{}, fmt.Errorf("%w: %s: identity mismatch", ErrCorruptQueue, key)
	}
	return item, nil
}

func marshalQueueItem(item QueueItem) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(item); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// pruneLocked keeps at most keep newest files in state, removing the oldest
// delivery-status records. It never touches pending delivery attempts.
func (q *Queue) pruneLocked(state string, keep int) {
	if keep <= 0 || state == statePending {
		return
	}
	items, err := q.listLocked(state)
	if err != nil || len(items) <= keep {
		return
	}
	for _, item := range items[:len(items)-keep] {
		_ = os.Remove(q.pathFor(state, item.IdempotencyKey))
	}
}

func (q *Queue) writeLocked(state string, item QueueItem) error {
	if item.SchemaVersion != queueSchemaVersion {
		return fmt.Errorf("evidence queue: unsupported item schema_version %d", item.SchemaVersion)
	}
	raw, err := marshalQueueItem(item)
	if err != nil {
		return err
	}
	return atomicfile.Write(q.pathFor(state, item.IdempotencyKey), raw, 0o600)
}

func (q *Queue) removeLocked(state, key string) error {
	err := os.Remove(q.pathFor(state, key))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (q *Queue) count(state string) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.countLocked(state)
}

func (q *Queue) countLocked(state string) (int, error) {
	entries, err := os.ReadDir(filepath.Join(q.root, state))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, de := range entries {
		if isAtomicWriteTemp(de.Name()) {
			continue
		}
		n++
	}
	return n, nil
}

// isAtomicWriteTemp reports whether name is a scratch file created by
// atomicfile.Write in the queue directory. Only the exact atomic-write prefix
// is ignored; any other unexpected file still fails loudly as corrupt.
func isAtomicWriteTemp(name string) bool {
	return strings.HasPrefix(name, ".tmp-watchman-")
}

func (q *Queue) list(state string) ([]QueueItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.listLocked(state)
}

func (q *Queue) listLocked(state string) ([]QueueItem, error) {
	dir := filepath.Join(q.root, state)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	items := make([]QueueItem, 0, len(entries))
	for _, de := range entries {
		name := de.Name()
		if isAtomicWriteTemp(name) {
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("%w: unexpected file %q", ErrCorruptQueue, name)
		}
		if de.IsDir() || de.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %q must be a regular file", ErrCorruptQueue, name)
		}
		info, ierr := de.Info()
		if ierr != nil {
			return nil, ierr
		}
		if secperm.TooPermissive(info.Mode().Perm(), 0o077) {
			return nil, fmt.Errorf("%w: %q has insecure permissions %04o", ErrCorruptQueue, name, info.Mode().Perm())
		}
		raw, rerr := os.ReadFile(filepath.Join(dir, name))
		if rerr != nil {
			return nil, rerr
		}
		var item QueueItem
		if derr := jsonscan.DecodeStrict(raw, &item); derr != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrCorruptQueue, name, derr)
		}
		if item.SchemaVersion != queueSchemaVersion || item.SinkID != q.sinkID {
			return nil, fmt.Errorf("%w: %s: identity mismatch", ErrCorruptQueue, name)
		}
		if item.Status != state {
			return nil, fmt.Errorf("%w: %s: status %q does not match directory", ErrCorruptQueue, name, item.Status)
		}
		if item.IdempotencyKey != strings.TrimSuffix(name, ".json") {
			return nil, fmt.Errorf("%w: %s: filename does not match idempotency key", ErrCorruptQueue, name)
		}
		items = append(items, item)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].CreatedAt != items[j].CreatedAt {
			return items[i].CreatedAt < items[j].CreatedAt
		}
		return items[i].IdempotencyKey < items[j].IdempotencyKey
	})
	return items, nil
}

func truncateError(msg string) string {
	msg = strings.TrimSpace(msg)
	if len(msg) > 512 {
		return msg[:512]
	}
	return msg
}
