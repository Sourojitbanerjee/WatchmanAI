// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
)

func compareFixture(t *testing.T, n int) []flightrecorder.Entry {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, SigningKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	var out []flightrecorder.Entry
	for i := 0; i < n; i++ {
		e, rerr := rec.RecordInput(context.Background(), receipt.BuildInput{
			Transport:          "fetch",
			ActionCategory:     receipt.CategoryNetworkEgress,
			RequestedOperation: "GET",
			Verdict:            decision.VerdictAllow,
			Outcome:            receipt.OutcomeAllowed,
		})
		if rerr != nil {
			t.Fatal(rerr)
		}
		out = append(out, e)
	}
	return out
}

func localResultFrom(entries []flightrecorder.Entry) Result {
	res := Result{Status: StatusValid, TargetKind: "directory"}
	for _, e := range entries {
		res.Events = append(res.Events, VerifiedEvent{
			Sequence:           e.Sequence,
			EntryHash:          e.EntryHash,
			AuthenticityStatus: StatusValid,
			CryptographicValid: true,
			Receipt:            e.Receipt,
		})
	}
	return res
}

func recordsFrom(t *testing.T, entries []flightrecorder.Entry) []sink.Record {
	t.Helper()
	out := make([]sink.Record, 0, len(entries))
	for _, e := range entries {
		rec, err := sink.RecordFromEntry(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

func TestCompareRemoteMatchesIdenticalChains(t *testing.T) {
	entries := compareFixture(t, 3)
	cmp, err := CompareRemote(localResultFrom(entries), recordsFrom(t, entries))
	if err != nil {
		t.Fatal(err)
	}
	if cmp.RewriteDetected || cmp.RollbackDetected || len(cmp.MissingRemote) != 0 {
		t.Fatalf("identical chains reported a mismatch: %+v", cmp)
	}
	if !cmp.HeadMatch || cmp.MatchedSequences != 3 {
		t.Fatalf("unexpected match state: %+v", cmp)
	}
	if got := RemoteVerificationStatus(localResultFrom(entries), cmp); got != StatusValid {
		t.Fatalf("want VALID, got %s", got)
	}
}

func TestCompareRemoteDetectsLocalRewrite(t *testing.T) {
	local := compareFixture(t, 2)
	other := compareFixture(t, 2) // same sequence numbers, different hashes
	cmp, err := CompareRemote(localResultFrom(local), recordsFrom(t, other))
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.RewriteDetected {
		t.Fatalf("local rewrite not detected: %+v", cmp)
	}
	if got := RemoteVerificationStatus(localResultFrom(local), cmp); got != StatusInvalid {
		t.Fatalf("want INVALID, got %s", got)
	}
}

func TestCompareRemoteDetectsRollback(t *testing.T) {
	local := compareFixture(t, 1)
	remote := compareFixture(t, 3)
	cmp, err := CompareRemote(localResultFrom(local), recordsFrom(t, remote))
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.RollbackDetected {
		t.Fatalf("rollback not detected: %+v", cmp)
	}
	if got := RemoteVerificationStatus(localResultFrom(local), cmp); got != StatusInvalid {
		t.Fatalf("want INVALID, got %s", got)
	}
}

func TestCompareRemoteDetectsMissingRemoteRecords(t *testing.T) {
	local := compareFixture(t, 3)
	remote := recordsFrom(t, local)
	cmp, err := CompareRemote(localResultFrom(local), remote[:1])
	if err != nil {
		t.Fatal(err)
	}
	if len(cmp.MissingRemote) != 2 || cmp.MissingRemote[0] != 2 || cmp.MissingRemote[1] != 3 {
		t.Fatalf("missing remote records not reported: %+v", cmp)
	}
	if got := RemoteVerificationStatus(localResultFrom(local), cmp); got != StatusIncomplete {
		t.Fatalf("want INCOMPLETE, got %s", got)
	}
}

func TestCompareRemoteIgnoresCheckpointAnchors(t *testing.T) {
	local := compareFixture(t, 2)
	other := compareFixture(t, 2)
	cp, err := sink.CheckpointRecord(other[0])
	if err != nil {
		t.Fatal(err)
	}
	cmp, cerr := CompareRemote(localResultFrom(local), []sink.Record{cp})
	if cerr != nil {
		t.Fatal(cerr)
	}
	if cmp.RewriteDetected {
		t.Fatalf("checkpoint anchor must not report a rewrite: %+v", cmp)
	}
	if len(cmp.MissingRemote) != 2 {
		t.Fatalf("checkpoint-only remote must report missing entries: %+v", cmp)
	}
}

func TestCompareRemoteRejectsTamperedRemoteRecord(t *testing.T) {
	entries := compareFixture(t, 1)
	remote := recordsFrom(t, entries)
	remote[0].EntryHash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := CompareRemote(localResultFrom(entries), remote); err == nil {
		t.Fatal("tampered remote record was accepted")
	}
}

func TestCompareRemoteNeverUpgradesLocalFailure(t *testing.T) {
	entries := compareFixture(t, 1)
	local := localResultFrom(entries)
	local.Status = StatusInvalid
	cmp, err := CompareRemote(local, recordsFrom(t, entries))
	if err != nil {
		t.Fatal(err)
	}
	if got := RemoteVerificationStatus(local, cmp); got != StatusInvalid {
		t.Fatalf("remote match upgraded an INVALID local result to %s", got)
	}
}
