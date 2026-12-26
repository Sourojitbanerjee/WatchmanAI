// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package flightrecorder implements Watchman's durable, append-only,
// tamper-evident, hash-chained local security evidence recorder.
package flightrecorder

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// CurrentEntrySchemaVersion identifies the supported flight-recorder entry schema.
	CurrentEntrySchemaVersion = 1

	// GenesisEntryHash binds the first entry (sequence 1) to a fixed zero digest.
	GenesisEntryHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

	entryDomainPrefix      = "watchman-recorder-entry-v1\x00"
	checkpointDomainPrefix = "watchman-recorder-checkpoint-v1\x00"
	maxEntryBytes          = 1024 * 1024
)

var (
	// ErrCorruptEvidence reports tampered, truncated, reordered, or structurally invalid storage.
	ErrCorruptEvidence = errors.New("flightrecorder: corrupted or tampered evidence")
	// ErrUnsupportedEntry reports an unrecognized recorder entry schema version.
	ErrUnsupportedEntry = errors.New("flightrecorder: unsupported entry schema_version")
	// ErrStorageExhausted reports storage limit exhaustion while existing sealed segments remain within retention_days.
	ErrStorageExhausted = errors.New("flightrecorder: maximum_storage_bytes reached with active retention window")
	// ErrUnsafeStoragePath reports a symlink, non-regular file, or overly permissive directory/file mode.
	ErrUnsafeStoragePath = errors.New("flightrecorder: unsafe evidence path or permissions")
	// ErrClosed reports operations invoked on a closed Recorder.
	ErrClosed = errors.New("flightrecorder: recorder is closed")
	// ErrWriterActive reports another live writer already owns the evidence directory.
	ErrWriterActive = errors.New("flightrecorder: evidence directory already has an active writer")
)

// SignatureRef cryptographically binds a receipt's signature metadata into
// the recorder entry hash without duplicating signature bytes across indexes.
type SignatureRef struct {
	Signed          bool   `json:"signed"`
	Alg             string `json:"alg,omitempty"`
	KeyPurpose      string `json:"key_purpose,omitempty"`
	KeyFingerprint  string `json:"key_fingerprint,omitempty"`
	SignatureSHA256 string `json:"signature_sha256,omitempty"`
}

// Entry is one immutable, hash-chained record in a Watchman flight-recorder segment.
type Entry struct {
	SchemaVersion int             `json:"schema_version"`
	Sequence      uint64          `json:"sequence"`
	Timestamp     string          `json:"timestamp"`
	ReceiptID     string          `json:"receipt_id"`
	ReceiptDigest string          `json:"receipt_digest"`
	PrevEntryHash string          `json:"prev_entry_hash"`
	EntryHash     string          `json:"entry_hash"`
	SignatureRef  SignatureRef    `json:"signature_ref"`
	Receipt       receipt.Receipt `json:"receipt"`
}

type entryCanonicalCore struct {
	SchemaVersion int             `json:"schema_version"`
	Sequence      uint64          `json:"sequence"`
	Timestamp     string          `json:"timestamp"`
	ReceiptID     string          `json:"receipt_id"`
	ReceiptDigest string          `json:"receipt_digest"`
	PrevEntryHash string          `json:"prev_entry_hash"`
	SignatureRef  SignatureRef    `json:"signature_ref"`
	Receipt       receipt.Receipt `json:"receipt"`
}

// Manifest tracks retention pruning anchors so deleted aged segments are
// accounted for explicitly rather than silently rewritten.
type Manifest struct {
	SchemaVersion           int    `json:"schema_version"`
	PrunedThroughSequence   uint64 `json:"pruned_through_sequence,omitempty"`
	PrunedAnchorEntryHash   string `json:"pruned_anchor_entry_hash,omitempty"`
	PrunedAnchorReceiptHash string `json:"pruned_anchor_receipt_hash,omitempty"`
	LastPrunedAt            string `json:"last_pruned_at,omitempty"`
}

// Checkpoint captures an optional periodic signed chain state snapshot.
type Checkpoint struct {
	SchemaVersion         int    `json:"schema_version"`
	Sequence              uint64 `json:"sequence"`
	EntryHash             string `json:"entry_hash"`
	ReceiptHash           string `json:"receipt_hash"`
	SegmentFile           string `json:"segment_file"`
	Timestamp             string `json:"timestamp"`
	SigningAlg            string `json:"signing_alg,omitempty"`
	SigningKeyPurpose     string `json:"signing_key_purpose,omitempty"`
	SigningKeyFingerprint string `json:"signing_key_fingerprint,omitempty"`
	Signature             string `json:"signature,omitempty"`
}

// CanonicalCoreBytes returns deterministic JSON bytes for Checkpoint signing/verification.
func (c Checkpoint) CanonicalCoreBytes() ([]byte, error) {
	cp := c
	cp.Signature = ""
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cp); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CheckpointPreimage returns the domain-separated signed byte slice for c.
func (c Checkpoint) CheckpointPreimage() ([]byte, error) {
	core, err := c.CanonicalCoreBytes()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(checkpointDomainPrefix)+len(core))
	out = append(out, checkpointDomainPrefix...)
	out = append(out, core...)
	return out, nil
}

// SignatureRefFromReceipt constructs a verified SignatureRef matching r.
func SignatureRefFromReceipt(r receipt.Receipt) SignatureRef {
	if !r.IsSigned() {
		return SignatureRef{Signed: false}
	}
	sum := sha256.Sum256([]byte(r.Signature))
	return SignatureRef{
		Signed:          true,
		Alg:             r.SigningAlg,
		KeyPurpose:      r.SigningKeyPurpose,
		KeyFingerprint:  r.SigningKeyFingerprint,
		SignatureSHA256: signing.FingerprintAlgorithm + ":" + hex.EncodeToString(sum[:]),
	}
}

// NewEntry builds and hashes a flight-recorder Entry wrapping r.
func NewEntry(seq uint64, prevEntryHash string, r receipt.Receipt) (Entry, error) {
	if seq == 0 {
		return Entry{}, fmt.Errorf("%w: sequence must be >= 1", ErrCorruptEvidence)
	}
	if prevEntryHash == "" {
		prevEntryHash = GenesisEntryHash
	}
	if err := r.ValidateStructure(); err != nil {
		return Entry{}, err
	}
	ts := r.Timestamp
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e := Entry{
		SchemaVersion: CurrentEntrySchemaVersion,
		Sequence:      seq,
		Timestamp:     ts,
		ReceiptID:     r.ReceiptID,
		ReceiptDigest: r.ReceiptHash,
		PrevEntryHash: prevEntryHash,
		SignatureRef:  SignatureRefFromReceipt(r),
		Receipt:       r,
	}
	h, err := e.ComputeHash()
	if err != nil {
		return Entry{}, err
	}
	e.EntryHash = h
	if err := e.Validate(); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// CanonicalCoreBytes serializes Entry without EntryHash for deterministic hashing.
func (e Entry) CanonicalCoreBytes() ([]byte, error) {
	core := entryCanonicalCore{
		SchemaVersion: e.SchemaVersion,
		Sequence:      e.Sequence,
		Timestamp:     e.Timestamp,
		ReceiptID:     e.ReceiptID,
		ReceiptDigest: e.ReceiptDigest,
		PrevEntryHash: e.PrevEntryHash,
		SignatureRef:  e.SignatureRef,
		Receipt:       e.Receipt,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(core); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// MarshalJSONLine returns compact deterministic single-line JSON for JSONL storage.
func (e Entry) MarshalJSONLine() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ComputeHash calculates "sha256:<hex>" over the canonical entry core.
func (e Entry) ComputeHash() (string, error) {
	core, err := e.CanonicalCoreBytes()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(entryDomainPrefix))
	_, _ = h.Write(core)
	return signing.FingerprintAlgorithm + ":" + hex.EncodeToString(h.Sum(nil)), nil
}

// Validate checks internal structural, digest, signature-ref, and receipt consistency.
func (e Entry) Validate() error {
	if e.SchemaVersion != CurrentEntrySchemaVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrUnsupportedEntry, e.SchemaVersion, CurrentEntrySchemaVersion)
	}
	if e.Sequence == 0 {
		return fmt.Errorf("%w: sequence must be >= 1", ErrCorruptEvidence)
	}
	if !strings.HasSuffix(e.Timestamp, "Z") {
		return fmt.Errorf("%w: entry timestamp %q must be UTC", ErrCorruptEvidence, e.Timestamp)
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Timestamp); err != nil {
		return fmt.Errorf("%w: invalid entry timestamp: %v", ErrCorruptEvidence, err)
	}
	if _, _, err := signing.ParseFingerprint(e.PrevEntryHash); err != nil {
		return fmt.Errorf("%w: prev_entry_hash: %v", ErrCorruptEvidence, err)
	}
	if _, _, err := signing.ParseFingerprint(e.EntryHash); err != nil {
		return fmt.Errorf("%w: entry_hash: %v", ErrCorruptEvidence, err)
	}
	if _, _, err := signing.ParseFingerprint(e.ReceiptDigest); err != nil {
		return fmt.Errorf("%w: receipt_digest: %v", ErrCorruptEvidence, err)
	}
	if err := e.Receipt.ValidateStructure(); err != nil {
		return err
	}
	if e.ReceiptID != e.Receipt.ReceiptID {
		return fmt.Errorf("%w: entry receipt_id %q != receipt %q", ErrCorruptEvidence, e.ReceiptID, e.Receipt.ReceiptID)
	}
	if subtle.ConstantTimeCompare([]byte(e.ReceiptDigest), []byte(e.Receipt.ReceiptHash)) != 1 {
		return fmt.Errorf("%w: entry receipt_digest does not match receipt.receipt_hash", ErrCorruptEvidence)
	}
	wantRef := SignatureRefFromReceipt(e.Receipt)
	if e.SignatureRef != wantRef {
		return fmt.Errorf("%w: signature_ref mismatch against embedded receipt", ErrCorruptEvidence)
	}
	expectedHash, err := e.ComputeHash()
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(e.EntryHash), []byte(expectedHash)) != 1 {
		return fmt.Errorf("%w: entry_hash mismatch", ErrCorruptEvidence)
	}
	return nil
}

// DecodeEntryStrict validates keys, depth, unsafe numbers, unknown fields, and digests for one JSONL line.
func DecodeEntryStrict(raw []byte) (Entry, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Entry{}, fmt.Errorf("%w: empty entry line", ErrCorruptEvidence)
	}
	if len(trimmed) > maxEntryBytes {
		return Entry{}, fmt.Errorf("%w: entry exceeds %d bytes", ErrCorruptEvidence, maxEntryBytes)
	}
	if err := jsonscan.ValidateFoldedKeys(trimmed, jsonscan.MaxNestingDepth); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrCorruptEvidence, err)
	}
	if err := jsonscan.RejectUnsafeNumbers(trimmed); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrCorruptEvidence, err)
	}
	var probe struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(trimmed, &probe); err == nil && probe.SchemaVersion != 0 && probe.SchemaVersion != CurrentEntrySchemaVersion {
		return Entry{}, fmt.Errorf("%w: got %d, want %d", ErrUnsupportedEntry, probe.SchemaVersion, CurrentEntrySchemaVersion)
	}
	if err := jsonscan.RejectNonCanonicalFields(trimmed, new(Entry)); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrCorruptEvidence, err)
	}
	var e Entry
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrCorruptEvidence, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return Entry{}, fmt.Errorf("%w: trailing JSON data in entry", ErrCorruptEvidence)
	} else if !errors.Is(err, io.EOF) {
		return Entry{}, fmt.Errorf("%w: %w", ErrCorruptEvidence, err)
	}
	if err := e.Validate(); err != nil {
		return Entry{}, err
	}
	return e, nil
}
