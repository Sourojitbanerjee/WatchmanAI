// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package sink defines Watchman's modular evidence sink contract. A sink
// receives already-recorded, hash-chained flight-recorder entries verbatim and
// must never modify local evidence.
package sink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// CurrentRecordSchemaVersion identifies the supported forwarded-record schema.
	CurrentRecordSchemaVersion = 1

	// KindEntry marks a forwarded flight-recorder entry.
	KindEntry = "entry"
	// KindCheckpoint marks a published chain-head checkpoint anchor.
	KindCheckpoint = "checkpoint"

	// PolicyBestEffort records locally and reports remote delivery failures.
	PolicyBestEffort = "best_effort"
	// PolicyFailClosed blocks protected operations when persistence cannot be met.
	PolicyFailClosed = "fail_closed"

	recordDigestDomain = "watchman-evidence-record-v1\x00"
	idempotencyDomain  = "watchman-evidence-idempotency-v1\x00"
)

// Delivery and acknowledgement errors.
var (
	// ErrQueueFull reports a bounded delivery queue at capacity.
	ErrQueueFull = fmt.Errorf("evidence sink: delivery queue is full")
	// ErrMalformedAck reports a remote response that does not prove acceptance.
	ErrMalformedAck = fmt.Errorf("evidence sink: malformed remote acknowledgement")
	// ErrRecordTooLarge reports a record above the configured request ceiling.
	ErrRecordTooLarge = fmt.Errorf("evidence sink: record exceeds maximum request size")
	// ErrDuplicate reports a record already present at the destination.
	ErrDuplicate = fmt.Errorf("evidence sink: duplicate record")
	// ErrUnsafeEndpoint reports an insecure or untrusted sink endpoint.
	ErrUnsafeEndpoint = fmt.Errorf("evidence sink: unsafe sink endpoint")
	// ErrClosed reports use of a closed sink.
	ErrClosed = fmt.Errorf("evidence sink: sink is closed")
)

// Record is the thin, versioned envelope used to forward one flight-recorder
// entry (or checkpoint anchor) without altering its canonical bytes.
type Record struct {
	SchemaVersion int             `json:"schema_version"`
	Kind          string          `json:"kind"`
	Sequence      uint64          `json:"sequence"`
	EntryHash     string          `json:"entry_hash"`
	ReceiptHash   string          `json:"receipt_hash"`
	PrevEntryHash string          `json:"prev_entry_hash,omitempty"`
	ReceiptID     string          `json:"receipt_id,omitempty"`
	EventID       string          `json:"event_id,omitempty"`
	Timestamp     string          `json:"timestamp"`
	Entry         json.RawMessage `json:"entry,omitempty"`
}

// Ack is the strict acknowledgement a destination returns for a delivered record.
// Verified is populated locally: it is true only when the destination echoed the
// idempotency key, record digest, and sequence of the record we sent.
type Ack struct {
	SchemaVersion       int    `json:"schema_version"`
	IdempotencyKey      string `json:"idempotency_key"`
	RecordDigest        string `json:"record_digest"`
	Sequence            uint64 `json:"sequence"`
	AcceptedAt          string `json:"accepted_at"`
	CheckpointSequence  uint64 `json:"checkpoint_sequence,omitempty"`
	CheckpointEntryHash string `json:"checkpoint_entry_hash,omitempty"`

	Verified bool `json:"-"`
}

// Sink delivers forwarded evidence records to one destination.
type Sink interface {
	// Name returns the operator-configured sink identifier.
	Name() string
	// Deliver sends rec and returns an acknowledgement on success.
	Deliver(ctx context.Context, rec Record) (Ack, error)
	// Close releases sink resources.
	Close() error
}

// RecordFromEntry builds a KindEntry record whose Entry field holds the exact
// canonical JSON produced for e, byte for byte.
func RecordFromEntry(e flightrecorder.Entry) (Record, error) {
	return recordFromEntry(e, KindEntry)
}

// CheckpointRecord builds a KindCheckpoint anchor for the chain head in e.
func CheckpointRecord(e flightrecorder.Entry) (Record, error) {
	return recordFromEntry(e, KindCheckpoint)
}

func recordFromEntry(e flightrecorder.Entry, kind string) (Record, error) {
	if err := e.Validate(); err != nil {
		return Record{}, err
	}
	line, err := e.MarshalJSONLine()
	if err != nil {
		return Record{}, err
	}
	raw := bytes.TrimSpace(line)
	if len(raw) == 0 {
		return Record{}, fmt.Errorf("%w: empty entry encoding", ErrMalformedAck)
	}
	if _, err := flightrecorder.DecodeEntryStrict(raw); err != nil {
		return Record{}, fmt.Errorf("evidence sink: entry does not round-trip: %w", err)
	}
	rec := Record{
		SchemaVersion: CurrentRecordSchemaVersion,
		Kind:          kind,
		Sequence:      e.Sequence,
		EntryHash:     e.EntryHash,
		ReceiptHash:   e.Receipt.ReceiptHash,
		PrevEntryHash: e.PrevEntryHash,
		ReceiptID:     e.Receipt.ReceiptID,
		EventID:       e.Receipt.EventID,
		Timestamp:     e.Timestamp,
		Entry:         json.RawMessage(append([]byte(nil), raw...)),
	}
	if err := rec.Validate(); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// Validate checks the envelope schema, kind, digests, and UTC timestamp.
func (r Record) Validate() error {
	if r.SchemaVersion != CurrentRecordSchemaVersion {
		return fmt.Errorf("evidence sink: unsupported record schema_version %d", r.SchemaVersion)
	}
	if r.Kind != KindEntry && r.Kind != KindCheckpoint {
		return fmt.Errorf("evidence sink: invalid record kind %q", r.Kind)
	}
	if r.Sequence == 0 {
		return fmt.Errorf("evidence sink: record sequence must be >= 1")
	}
	for name, val := range map[string]string{
		"entry_hash":   r.EntryHash,
		"receipt_hash": r.ReceiptHash,
	} {
		if _, _, err := signing.ParseFingerprint(val); err != nil {
			return fmt.Errorf("evidence sink: %s: %w", name, err)
		}
	}
	if r.PrevEntryHash != "" {
		if _, _, err := signing.ParseFingerprint(r.PrevEntryHash); err != nil {
			return fmt.Errorf("evidence sink: prev_entry_hash: %w", err)
		}
	}
	if !strings.HasSuffix(r.Timestamp, "Z") {
		return fmt.Errorf("evidence sink: record timestamp %q must be UTC", r.Timestamp)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.Timestamp); err != nil {
		return fmt.Errorf("evidence sink: invalid record timestamp: %w", err)
	}
	if r.Kind == KindEntry {
		if len(r.Entry) == 0 {
			return fmt.Errorf("evidence sink: entry record is missing embedded entry bytes")
		}
		entry, err := flightrecorder.DecodeEntryStrict(r.Entry)
		if err != nil {
			return fmt.Errorf("evidence sink: embedded entry: %w", err)
		}
		if entry.Sequence != r.Sequence || entry.EntryHash != r.EntryHash {
			return fmt.Errorf("evidence sink: embedded entry does not match envelope")
		}
		if entry.Receipt.ReceiptHash != r.ReceiptHash {
			return fmt.Errorf("evidence sink: embedded receipt hash does not match envelope")
		}
	}
	return nil
}

// CanonicalBytes returns deterministic JSON bytes for digesting and transmission.
func (r Record) CanonicalBytes() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Digest returns "sha256:<hex>" over the canonical record bytes.
func (r Record) Digest() (string, error) {
	raw, err := r.CanonicalBytes()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(recordDigestDomain))
	_, _ = h.Write(raw)
	return signing.FingerprintAlgorithm + ":" + hex.EncodeToString(h.Sum(nil)), nil
}

// IdempotencyKey derives a stable per-sink key binding sink, receipt chain
// position, and receipt hash so retries and duplicate delivery collapse.
func (r Record) IdempotencyKey(sinkID string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(idempotencyDomain))
	_, _ = h.Write([]byte(strings.TrimSpace(sinkID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(r.Kind))
	_, _ = h.Write([]byte{0})
	_, _ = fmt.Fprintf(h, "%d", r.Sequence)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(r.ReceiptHash))
	return hex.EncodeToString(h.Sum(nil))
}

// DecodeAckStrict rejects duplicate keys, unknown fields, and unsafe numbers.
func DecodeAckStrict(raw []byte) (Ack, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Ack{}, fmt.Errorf("%w: empty acknowledgement body", ErrMalformedAck)
	}
	if len(trimmed) > 64*1024 {
		return Ack{}, fmt.Errorf("%w: acknowledgement body too large", ErrMalformedAck)
	}
	var ack Ack
	if err := jsonscan.DecodeStrict(trimmed, &ack); err != nil {
		return Ack{}, fmt.Errorf("%w: %v", ErrMalformedAck, err)
	}
	if ack.SchemaVersion != CurrentRecordSchemaVersion {
		return Ack{}, fmt.Errorf("%w: unsupported ack schema_version %d", ErrMalformedAck, ack.SchemaVersion)
	}
	if strings.TrimSpace(ack.IdempotencyKey) == "" || strings.TrimSpace(ack.RecordDigest) == "" {
		return Ack{}, fmt.Errorf("%w: missing idempotency key or record digest", ErrMalformedAck)
	}
	if _, _, err := signing.ParseFingerprint(ack.RecordDigest); err != nil {
		return Ack{}, fmt.Errorf("%w: %v", ErrMalformedAck, err)
	}
	if ack.Sequence == 0 {
		return Ack{}, fmt.Errorf("%w: missing sequence", ErrMalformedAck)
	}
	if !strings.HasSuffix(ack.AcceptedAt, "Z") {
		return Ack{}, fmt.Errorf("%w: accepted_at must be UTC", ErrMalformedAck)
	}
	if _, err := time.Parse(time.RFC3339Nano, ack.AcceptedAt); err != nil {
		return Ack{}, fmt.Errorf("%w: invalid accepted_at: %v", ErrMalformedAck, err)
	}
	return ack, nil
}

// ValidateFor confirms that ack echoes the identity of the record we sent.
func (a Ack) ValidateFor(r Record, sinkID string) error {
	wantKey := r.IdempotencyKey(sinkID)
	if a.IdempotencyKey != wantKey {
		return fmt.Errorf("%w: idempotency key mismatch", ErrMalformedAck)
	}
	wantDigest, err := r.Digest()
	if err != nil {
		return err
	}
	if a.RecordDigest != wantDigest {
		return fmt.Errorf("%w: record digest mismatch", ErrMalformedAck)
	}
	if a.Sequence != r.Sequence {
		return fmt.Errorf("%w: sequence mismatch", ErrMalformedAck)
	}
	return nil
}

// ValidatePolicy reports whether policy is a supported delivery policy.
func ValidatePolicy(policy string) error {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case PolicyBestEffort, PolicyFailClosed:
		return nil
	default:
		return fmt.Errorf("evidence sink: delivery policy %q must be %s or %s", policy, PolicyBestEffort, PolicyFailClosed)
	}
}

// Local adapts the primary flight recorder to the Sink contract. It never
// re-appends entries; it confirms that the forwarded record is already durable
// in local storage and returns a verified acknowledgement.
type Local struct {
	recorder *flightrecorder.Recorder
	now      func() time.Time
}

// NewLocal constructs a local sink over an open Recorder.
func NewLocal(rec *flightrecorder.Recorder) (*Local, error) {
	if rec == nil {
		return nil, fmt.Errorf("evidence sink: nil local recorder")
	}
	return &Local{recorder: rec, now: time.Now}, nil
}

// Name returns the reserved local sink identifier.
func (l *Local) Name() string { return "local" }

// Deliver confirms local durability of rec and returns a verified acknowledgement.
func (l *Local) Deliver(_ context.Context, rec Record) (Ack, error) {
	if l == nil || l.recorder == nil {
		return Ack{}, ErrClosed
	}
	if err := rec.Validate(); err != nil {
		return Ack{}, err
	}
	st, err := l.recorder.Status()
	if err != nil {
		return Ack{}, err
	}
	if rec.Sequence > st.HeadSequence {
		return Ack{}, fmt.Errorf("%w: local head sequence %d is behind record %d", ErrDuplicate, st.HeadSequence, rec.Sequence)
	}
	digest, err := rec.Digest()
	if err != nil {
		return Ack{}, err
	}
	key := rec.IdempotencyKey(l.Name())
	return Ack{
		SchemaVersion:  CurrentRecordSchemaVersion,
		IdempotencyKey: key,
		RecordDigest:   digest,
		Sequence:       rec.Sequence,
		AcceptedAt:     l.now().UTC().Format(time.RFC3339Nano),
		Verified:       true,
	}, nil
}

// Close is a no-op: the local recorder owns its own lifecycle.
func (l *Local) Close() error { return nil }
