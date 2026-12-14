// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
)

type remoteChain struct {
	dir     string
	entries []flightrecorder.Entry
	pub     ed25519.PublicKey
}

func buildRemoteChain(t *testing.T, n, checkpointInterval int) remoteChain {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := flightrecorder.Open(flightrecorder.Config{
		Dir:                dir,
		SigningKey:         priv,
		FsyncPolicy:        flightrecorder.FsyncEveryEntry,
		CheckpointInterval: checkpointInterval,
		SignCheckpoints:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	var entries []flightrecorder.Entry
	for i := 0; i < n; i++ {
		e, rerr := rec.RecordInput(context.Background(), receipt.BuildInput{
			Transport:          "mcp_stdio",
			ActionCategory:     receipt.CategoryMCPMediation,
			RequestedOperation: "tools/call",
			Verdict:            decision.VerdictAllow,
			Outcome:            receipt.OutcomeAllowed,
		})
		if rerr != nil {
			t.Fatal(rerr)
		}
		entries = append(entries, e)
	}
	return remoteChain{dir: dir, entries: entries, pub: pub}
}

func remoteRecords(t *testing.T, entries []flightrecorder.Entry) []sink.Record {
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

func TestVerifyRemoteValidChains(t *testing.T) {
	chain := buildRemoteChain(t, 3, 2)
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}, RequireSignature: true},
		RemoteRecords:   remoteRecords(t, chain.entries),
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusValid {
		t.Fatalf("want VALID, got %s (%s)", res.Status, res.Summary)
	}
	if !res.RemoteAuthenticityVerified || !res.LocalAuthenticityVerified {
		t.Fatalf("authenticity not established: %+v", res)
	}
	if res.MatchedSequences != 3 || res.RewriteDetected || res.RollbackDetected {
		t.Fatalf("comparison mismatch: %+v", res)
	}
}

func TestVerifyRemoteMissingRemoteRecords(t *testing.T) {
	chain := buildRemoteChain(t, 3, 2)
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteRecords:   remoteRecords(t, chain.entries[:1]),
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusIncomplete {
		t.Fatalf("want INCOMPLETE, got %s", res.Status)
	}
	if len(res.MissingRemote) != 2 {
		t.Fatalf("missing remote records not reported: %+v", res.MissingRemote)
	}
	if res.LocalChainIntact != true {
		t.Fatal("local chain should stay intact")
	}
}

func TestVerifyRemoteMissingLocalRecordsDetectedAsRollback(t *testing.T) {
	local := buildRemoteChain(t, 1, 2)
	remote := buildRemoteChain(t, 3, 2)
	res, err := VerifyRemote(local.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{local.pub}},
		RemoteRecords:   remoteRecords(t, remote.entries),
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.RollbackDetected || res.Status != StatusInvalid {
		t.Fatalf("want rollback INVALID, got %+v", res)
	}
	if len(res.MissingLocal) == 0 {
		t.Fatal("missing local records not reported")
	}
}

func TestVerifyRemoteLocalRewrite(t *testing.T) {
	local := buildRemoteChain(t, 2, 2)
	other := buildRemoteChain(t, 2, 2)
	res, err := VerifyRemote(local.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{local.pub}},
		RemoteRecords:   remoteRecords(t, other.entries),
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.RewriteDetected || res.Status != StatusInvalid {
		t.Fatalf("want rewrite INVALID, got %+v", res)
	}
}

func TestVerifyRemoteTamperedRecord(t *testing.T) {
	chain := buildRemoteChain(t, 2, 2)
	recs := remoteRecords(t, chain.entries)
	recs[0].EntryHash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteRecords:   recs,
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.RemoteTampered || res.Status != StatusInvalid {
		t.Fatalf("want tampering INVALID, got %+v", res)
	}
}

func TestVerifyRemoteInvalidAndUnknownSignatures(t *testing.T) {
	chain := buildRemoteChain(t, 1, 2)
	other := buildRemoteChain(t, 1, 2)

	// Unknown signing key: structurally valid, signed by a key we do not trust.
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteRecords:   remoteRecords(t, other.entries),
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.RemoteUntrustedRecords == 0 {
		t.Fatalf("unknown signing key not reported: %+v", res)
	}
	if res.Status != StatusUntrusted && res.Status != StatusInvalid {
		t.Fatalf("want UNTRUSTED/INVALID, got %s", res.Status)
	}

	// Corrupted signature bytes: entry hash no longer matches and the record is invalid.
	recs := remoteRecords(t, chain.entries)
	bad := recs[0]
	var decoded map[string]any
	if uerr := jsonUnmarshalForTest(bad.Entry, &decoded); uerr != nil {
		t.Fatal(uerr)
	}
	receiptMap, _ := decoded["receipt"].(map[string]any)
	receiptMap["signature"] = "AAAA"
	bad.Entry = mustMarshalForTest(t, decoded)
	res, err = VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteRecords:   []sink.Record{bad},
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusInvalid || res.RemoteInvalidRecords == 0 {
		t.Fatalf("corrupted signature not detected: %+v", res)
	}
}

func TestVerifyRemoteCheckpoints(t *testing.T) {
	chain := buildRemoteChain(t, 2, 1) // checkpoint after each entry
	recs := remoteRecords(t, chain.entries)
	cp, err := sink.CheckpointRecord(chain.entries[1])
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:            VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteRecords:     append(recs, cp),
		RemoteAvailable:   true,
		RequireCheckpoint: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.CheckpointsVerified != 1 || res.Status != StatusValid {
		t.Fatalf("checkpoint not verified: %+v", res)
	}
}

func TestVerifyRemoteMissingAndCorruptedCheckpoints(t *testing.T) {
	chain := buildRemoteChain(t, 1, 1000) // no local checkpoints
	other := buildRemoteChain(t, 1, 1)
	cp, err := sink.CheckpointRecord(other.entries[0])
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:            VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteRecords:     []sink.Record{cp},
		RemoteAvailable:   true,
		RequireCheckpoint: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.CheckpointsMissing != 1 || res.Status != StatusIncomplete {
		t.Fatalf("missing checkpoint not reported: %+v", res)
	}

	// A remote checkpoint whose hashes disagree with the local signed checkpoint.
	withCps := buildRemoteChain(t, 2, 1)
	cpRec, cerr := sink.CheckpointRecord(withCps.entries[1])
	if cerr != nil {
		t.Fatal(cerr)
	}
	cpRec.EntryHash = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	res, err = VerifyRemote(withCps.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{withCps.pub}},
		RemoteRecords:   append(remoteRecords(t, withCps.entries), cpRec),
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.CheckpointsInvalid == 0 || res.Status != StatusInvalid {
		t.Fatalf("corrupted checkpoint not detected: %+v", res)
	}
}

func TestVerifyRemoteUnavailableAndEmpty(t *testing.T) {
	chain := buildRemoteChain(t, 2, 2)
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteAvailable: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusIncomplete || res.RemoteAvailable {
		t.Fatalf("unavailable remote must be INCOMPLETE: %+v", res)
	}

	empty := buildRemoteChain(t, 0, 2)
	res, err = VerifyRemote(empty.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{empty.pub}},
		RemoteRecords:   nil,
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusIncomplete {
		t.Fatalf("empty evidence must be INCOMPLETE, got %s", res.Status)
	}
}

func TestVerifyRemoteIntegrityFailureIsInvalidNotUnavailable(t *testing.T) {
	chain := buildRemoteChain(t, 2, 2)
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:                 VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}},
		RemoteAvailable:        false,
		RemoteIntegrityFailure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusInvalid || !res.RemoteTampered {
		t.Fatalf("remote integrity failure must be INVALID: %+v", res)
	}
}

func jsonUnmarshalForTest(raw []byte, v any) error { return json.Unmarshal(raw, v) }

func mustMarshalForTest(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyRemoteStrictPermissionFailure(t *testing.T) {
	chain := buildRemoteChain(t, 1, 2)
	if err := os.Chmod(chain.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(chain.dir, 0o700) })
	res, err := VerifyRemote(chain.dir, RemoteVerifyOptions{
		Verify:          VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{chain.pub}, StrictPermissions: true},
		RemoteRecords:   remoteRecords(t, chain.entries),
		RemoteAvailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusInvalid || res.LocalChainIntact {
		t.Fatalf("permissive evidence dir not rejected: %+v", res)
	}
}
