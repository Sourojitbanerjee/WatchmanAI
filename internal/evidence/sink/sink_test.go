// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package sink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
)

func secureTempDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod evidence: %v", err)
	}
	return dir
}

func newTestEntry(t *testing.T) flightrecorder.Entry {
	t.Helper()
	dir := secureTempDir(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := flightrecorder.Open(flightrecorder.Config{
		Dir:         dir,
		SigningKey:  priv,
		FsyncPolicy: flightrecorder.FsyncEveryEntry,
	})
	if err != nil {
		t.Fatalf("open recorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	entry, err := rec.RecordInput(context.Background(), receipt.BuildInput{
		Transport:          "mcp_stdio",
		ActionCategory:     receipt.CategoryMCPMediation,
		RequestedOperation: "tools/call",
		Verdict:            decision.VerdictAllow,
		Outcome:            receipt.OutcomeAllowed,
	})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return entry
}

func TestRecordFromEntryRoundTrip(t *testing.T) {
	entry := newTestEntry(t)
	rec, err := RecordFromEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Kind != KindEntry || rec.Sequence != entry.Sequence {
		t.Fatalf("unexpected record: %+v", rec)
	}
	decoded, err := flightrecorder.DecodeEntryStrict(rec.Entry)
	if err != nil {
		t.Fatalf("embedded entry does not decode: %v", err)
	}
	if decoded.EntryHash != entry.EntryHash {
		t.Fatalf("embedded entry hash changed")
	}
	raw, err := rec.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	var round Record
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	if err := round.Validate(); err != nil {
		t.Fatalf("round-trip record invalid: %v", err)
	}
	d1, err := rec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	d2, err := round.Digest()
	if err != nil || d1 != d2 {
		t.Fatalf("digest not stable: %s vs %s (%v)", d1, d2, err)
	}
}

func TestIdempotencyKeyIsPerSink(t *testing.T) {
	entry := newTestEntry(t)
	rec, err := RecordFromEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	a := rec.IdempotencyKey("primary")
	b := rec.IdempotencyKey("primary")
	c := rec.IdempotencyKey("secondary")
	if a != b {
		t.Fatalf("idempotency key is not stable")
	}
	if a == c {
		t.Fatalf("idempotency key must differ per sink")
	}
}

func TestAckStrictDecodeRejectsBadInput(t *testing.T) {
	entry := newTestEntry(t)
	rec, err := RecordFromEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := rec.Digest()
	good := Ack{
		SchemaVersion:  CurrentRecordSchemaVersion,
		IdempotencyKey: rec.IdempotencyKey("primary"),
		RecordDigest:   digest,
		Sequence:       rec.Sequence,
		AcceptedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, _ := json.Marshal(good)
	ack, err := DecodeAckStrict(raw)
	if err != nil {
		t.Fatalf("good ack rejected: %v", err)
	}
	if err := ack.ValidateFor(rec, "primary"); err != nil {
		t.Fatalf("good ack does not match: %v", err)
	}

	bad := []string{
		`{"schema_version":1,"idempotency_key":"x","record_digest":"sha256:zz","sequence":1,"accepted_at":"2026-01-01T00:00:00Z","unknown":true}`,
		`{"schema_version":1,"idempotency_key":"x","idempotency_key":"y","record_digest":"` + digest + `","sequence":1,"accepted_at":"2026-01-01T00:00:00Z"}`,
		`{"schema_version":2,"idempotency_key":"x","record_digest":"` + digest + `","sequence":1,"accepted_at":"2026-01-01T00:00:00Z"}`,
		`not-json`,
	}
	for i, payload := range bad {
		if _, err := DecodeAckStrict([]byte(payload)); !errors.Is(err, ErrMalformedAck) {
			t.Fatalf("case %d: want ErrMalformedAck, got %v", i, err)
		}
	}

	wrong := Ack{SchemaVersion: 1, IdempotencyKey: good.IdempotencyKey, RecordDigest: good.RecordDigest, Sequence: good.Sequence + 1, AcceptedAt: good.AcceptedAt}
	if err := wrong.ValidateFor(rec, "primary"); !errors.Is(err, ErrMalformedAck) {
		t.Fatalf("sequence mismatch not rejected: %v", err)
	}
	if err := good.ValidateFor(rec, "other-sink"); !errors.Is(err, ErrMalformedAck) {
		t.Fatalf("key mismatch not rejected: %v", err)
	}
}

func TestLocalSinkConfirmsDurability(t *testing.T) {
	dir := secureTempDir(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	r, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, SigningKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	entry, err := r.RecordInput(context.Background(), receipt.BuildInput{
		Transport:          "fetch",
		ActionCategory:     receipt.CategoryNetworkEgress,
		RequestedOperation: "GET",
		Verdict:            decision.VerdictAllow,
		Outcome:            receipt.OutcomeAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	local, err := NewLocal(r)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := RecordFromEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := local.Deliver(context.Background(), rec)
	if err != nil {
		t.Fatalf("local deliver: %v", err)
	}
	if !ack.Verified {
		t.Fatal("local acknowledgement must be verified")
	}
	rec.Sequence = entry.Sequence + 5
	rec.EntryHash = entry.EntryHash
	if _, err := local.Deliver(context.Background(), rec); err == nil {
		t.Fatal("record ahead of local head must be rejected")
	}
}

func TestValidatePolicy(t *testing.T) {
	for _, ok := range []string{PolicyBestEffort, PolicyFailClosed} {
		if err := ValidatePolicy(ok); err != nil {
			t.Fatalf("%s rejected: %v", ok, err)
		}
	}
	if err := ValidatePolicy("yolo"); err == nil {
		t.Fatal("unknown policy accepted")
	}
}
