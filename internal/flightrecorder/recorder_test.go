// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package flightrecorder_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func testInput(i int) receipt.BuildInput {
	return receipt.BuildInput{
		Timestamp:          time.Date(2026, 12, 15, 0, 0, i, 0, time.UTC),
		AgentID:            "agent-fr",
		SessionID:          "sess-1234567890",
		Transport:          "mcp_stdio",
		ActionCategory:     receipt.CategoryToolInvocation,
		RequestedOperation: "tools/call",
		Target:             fmt.Sprintf("tool_%d", i),
		Verdict:            decision.VerdictAllow,
	}
}

func TestFlightRecorderChainRestartAndTamperDetection(t *testing.T) {
	t.Parallel()

	pub, priv, _ := signing.GenerateKeyPair()
	dir := filepath.Join(t.TempDir(), "evidence")

	rec, err := flightrecorder.Open(flightrecorder.Config{
		Dir:                dir,
		SigningKey:         priv,
		CheckpointInterval: 2,
		SignCheckpoints:    true,
		MaxEntriesPerFile:  2,
		FsyncPolicy:        flightrecorder.FsyncEveryEntry,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	var entries []flightrecorder.Entry
	for i := 1; i <= 5; i++ {
		e, err := rec.RecordInput(t.Context(), testInput(i))
		if err != nil {
			t.Fatalf("RecordInput(%d): %v", i, err)
		}
		if e.Sequence != uint64(i) {
			t.Fatalf("got seq %d want %d", e.Sequence, i)
		}
		if err := receipt.VerifySignature(e.Receipt, pub); err != nil {
			t.Fatalf("receipt sig(%d): %v", i, err)
		}
		entries = append(entries, e)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen recovers head sequence 5 -> next seq 6 across 3 rotated segments.
	rec2, err := flightrecorder.Open(flightrecorder.Config{
		Dir:               dir,
		SigningKey:        priv,
		MaxEntriesPerFile: 2,
	})
	if err != nil {
		t.Fatalf("reopen clean dir: %v", err)
	}
	st, _ := rec2.Status()
	if st.HeadSequence != 5 || st.SegmentCount != 3 || st.HeadEntryHash != entries[4].EntryHash {
		t.Fatalf("unexpected status after reopen: %+v", st)
	}
	e6, err := rec2.RecordInput(t.Context(), testInput(6))
	if err != nil || e6.Sequence != 6 || e6.PrevEntryHash != entries[4].EntryHash {
		t.Fatalf("seq 6 continuity mismatch: e6=%+v err=%v", e6, err)
	}
	_ = rec2.Close()

	// Helper writing a fresh copy of seg dir or tampering specific lines.
	seg1Path := filepath.Join(dir, "segments", "seg-000001.jsonl")
	origSeg1, _ := os.ReadFile(seg1Path)
	seg1Lines := strings.Split(strings.TrimSuffix(string(origSeg1), "\n"), "\n")

	// 1. Modified entry detected on Open.
	modSeg1 := strings.Replace(string(origSeg1), "tool_1", "tool_tampered", 1)
	_ = os.WriteFile(seg1Path, []byte(modSeg1), 0o600)
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence on modified entry, got %v", err)
	}

	// 2. Deleted entry detected (dropping line 1 breaks seq=1 continuity / prev hash).
	_ = os.WriteFile(seg1Path, []byte(seg1Lines[1]+"\n"), 0o600)
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence on deleted entry, got %v", err)
	}

	// 3. Reordered entries detected.
	_ = os.WriteFile(seg1Path, []byte(seg1Lines[1]+"\n"+seg1Lines[0]+"\n"), 0o600)
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence on reordered entries, got %v", err)
	}

	// 4. Duplicate sequence detected.
	_ = os.WriteFile(seg1Path, []byte(seg1Lines[0]+"\n"+seg1Lines[0]+"\n"), 0o600)
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence on duplicate sequence, got %v", err)
	}

	// 5. Truncated trailing line (no newline / partial JSON) not silently repaired.
	_ = os.WriteFile(seg1Path, origSeg1, 0o600)
	seg3Path := filepath.Join(dir, "segments", "seg-000003.jsonl")
	origSeg3, _ := os.ReadFile(seg3Path)
	_ = os.WriteFile(seg3Path, append(origSeg3, []byte(`{"schema_version":1,"seq`)...), 0o600)
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence on truncated final entry, got %v", err)
	}

	// 6. Corrupted final entry with newline detected.
	_ = os.WriteFile(seg3Path, append(origSeg3, []byte(`{"corrupt":true}`+"\n")...), 0o600)
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence on corrupted final entry, got %v", err)
	}

	// 7. Missing predecessor segment (delete seg-000002.jsonl while keeping seg-000001 and seg-000003).
	_ = os.WriteFile(seg3Path, origSeg3, 0o600)
	seg2Path := filepath.Join(dir, "segments", "seg-000002.jsonl")
	if err := os.Remove(seg2Path); err != nil {
		t.Fatal(err)
	}
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence on missing predecessor segment, got %v", err)
	}
}

func TestFlightRecorderSymlinksPermissionsConcurrencyFailuresAndRetention(t *testing.T) {
	t.Parallel()

	// Symlink attacks and unsafe permissions (Unix).
	if runtime.GOOS != "windows" {
		base := t.TempDir()
		realTarget := filepath.Join(base, "real")
		_ = os.Mkdir(realTarget, 0o700)
		symDir := filepath.Join(base, "sym_evidence")
		if err := os.Symlink(realTarget, symDir); err != nil {
			t.Fatal(err)
		}
		if _, err := flightrecorder.Open(flightrecorder.Config{Dir: symDir}); !errors.Is(err, flightrecorder.ErrUnsafeStoragePath) {
			t.Fatalf("expected ErrUnsafeStoragePath on symlink dir, got %v", err)
		}

		badPermDir := filepath.Join(base, "world_open")
		_ = os.Mkdir(badPermDir, 0o755)
		_ = os.Chmod(badPermDir, 0o755)
		if _, err := flightrecorder.Open(flightrecorder.Config{Dir: badPermDir}); !errors.Is(err, flightrecorder.ErrUnsafeStoragePath) {
			t.Fatalf("expected ErrUnsafeStoragePath on 0755 dir, got %v", err)
		}
	}

	// Concurrent writers through one Recorder handle, and lifetime-exclusive
	// ownership rejecting a second Recorder instance in the same process.
	concDir := filepath.Join(t.TempDir(), "conc")
	r1, err := flightrecorder.Open(flightrecorder.Config{Dir: concDir, MaxEntriesPerFile: 25, FsyncPolicy: flightrecorder.FsyncNone})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: concDir, MaxEntriesPerFile: 25, FsyncPolicy: flightrecorder.FsyncNone}); !errors.Is(err, flightrecorder.ErrWriterActive) {
		t.Fatalf("expected ErrWriterActive for second live Recorder, got %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 80)
	for g := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := range 20 {
				if _, err := r1.RecordInput(t.Context(), testInput(worker*100+j)); err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent RecordInput error: %v", err)
	}
	if err := r1.Close(); err != nil {
		t.Fatal(err)
	}

	checkRec, err := flightrecorder.Open(flightrecorder.Config{Dir: concDir})
	if err != nil {
		t.Fatalf("reopen after concurrent writers failed: %v", err)
	}
	st, _ := checkRec.Status()
	if st.HeadSequence != 80 {
		t.Fatalf("expected 80 monotonic sequential entries, got %d", st.HeadSequence)
	}
	_ = checkRec.Close()

	// Disk write / fsync failure must NOT advance chain head or claim durable success.
	failDir := filepath.Join(t.TempDir(), "fail")
	hookErr := errors.New("simulated EIO")
	failMode := true
	rFail, err := flightrecorder.Open(flightrecorder.Config{
		Dir:         failDir,
		FsyncPolicy: flightrecorder.FsyncEveryEntry,
		WriteHook: func([]byte) error {
			if failMode {
				return hookErr
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rFail.RecordInput(t.Context(), testInput(1)); !errors.Is(err, hookErr) {
		t.Fatalf("expected simulated write hook error, got %v", err)
	}
	stFail, _ := rFail.Status()
	if stFail.HeadSequence != 0 {
		t.Fatalf("failed write must not advance head sequence, got %d", stFail.HeadSequence)
	}
	failMode = false
	okEntry, err := rFail.RecordInput(t.Context(), testInput(2))
	if err != nil || okEntry.Sequence != 1 {
		t.Fatalf("recovery write after transient failure failed: entry=%+v err=%v", okEntry, err)
	}
	_ = rFail.Close()

	// Bounded storage exhaustion vs retention pruning.
	nowTime := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	retDir := filepath.Join(t.TempDir(), "retention")
	rRet, err := flightrecorder.Open(flightrecorder.Config{
		Dir:               retDir,
		MaxEntriesPerFile: 1,
		MaxStorageBytes:   1600,
		RetentionDays:     7,
		FsyncPolicy:       flightrecorder.FsyncNone,
		Now:               func() time.Time { return nowTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	inOld := testInput(1)
	inOld.Timestamp = nowTime
	if _, err := rRet.RecordInput(t.Context(), inOld); err != nil {
		t.Fatal(err)
	}
	// Advance only 1 day (inside 7-day retention window) -> second entry hits ErrStorageExhausted!
	nowTime = nowTime.Add(24 * time.Hour)
	inMid := testInput(2)
	inMid.Timestamp = nowTime
	if _, err := rRet.RecordInput(t.Context(), inMid); !errors.Is(err, flightrecorder.ErrStorageExhausted) {
		t.Fatalf("expected ErrStorageExhausted within active retention window, got %v", err)
	}

	// Advance 20 days past 7-day retention -> oldest sealed segment can prune cleanly with manifest anchor.
	nowTime = nowTime.Add(20 * 24 * time.Hour)
	inFuture := testInput(4)
	inFuture.Timestamp = nowTime
	if _, err := rRet.RecordInput(t.Context(), inFuture); err != nil {
		t.Fatalf("expected retention prune to make room cleanly, got %v", err)
	}
	_ = rRet.Close()

	rReopen, err := flightrecorder.Open(flightrecorder.Config{Dir: retDir})
	if err != nil {
		t.Fatalf("reopen after retention pruning failed: %v", err)
	}
	_ = rReopen.Close()
}

func TestFlightRecorderWriterLeaseDiagnosticsStaleLeaseAndUnsafePath(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "lease")
	r1, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, FsyncPolicy: flightrecorder.FsyncEveryEntry})
	if err != nil {
		t.Fatal(err)
	}
	leasePath := filepath.Join(dir, "recorder.lease")
	rawLease, err := os.ReadFile(leasePath)
	if err != nil {
		t.Fatalf("read writer lease: %v", err)
	}
	var lease1 struct {
		SchemaVersion  int    `json:"schema_version"`
		OwnerID        string `json:"owner_id"`
		PID            int    `json:"pid"`
		StartedAtUTC   string `json:"started_at_utc"`
		LockAuthority  string `json:"lock_authority"`
		LeaseAuthority string `json:"lease_authority"`
	}
	if err := json.Unmarshal(rawLease, &lease1); err != nil {
		t.Fatalf("decode writer lease: %v", err)
	}
	if lease1.SchemaVersion != 1 || !strings.HasPrefix(lease1.OwnerID, "writer_") || lease1.PID != os.Getpid() || lease1.StartedAtUTC == "" {
		t.Fatalf("unexpected writer lease: %+v", lease1)
	}
	if lease1.LockAuthority != "os_file_lock" || lease1.LeaseAuthority != "diagnostic_only" {
		t.Fatalf("lease must document that the OS lock is authoritative: %+v", lease1)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(leasePath)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("lease permissions = %04o, want 0600", info.Mode().Perm())
		}
	}

	// A rejected second writer must not overwrite the active writer's lease.
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrWriterActive) {
		t.Fatalf("expected ErrWriterActive, got %v", err)
	}
	stillLease, _ := os.ReadFile(leasePath)
	if !bytes.Equal(stillLease, rawLease) {
		t.Fatalf("rejected second writer changed the active lease")
	}
	if err := r1.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leasePath); !os.IsNotExist(err) {
		t.Fatalf("clean Close must remove the diagnostic lease, stat err=%v", err)
	}

	// A stale/corrupt lease left by a crashed writer must never block a new owner.
	stale := []byte("{not-json stale lease from pid 999999 with future timestamp}")
	if err := os.WriteFile(leasePath, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	r2, err := flightrecorder.Open(flightrecorder.Config{Dir: dir})
	if err != nil {
		t.Fatalf("stale lease blocked new writer: %v", err)
	}
	rawLease2, err := os.ReadFile(leasePath)
	if err != nil || bytes.Equal(rawLease2, stale) {
		t.Fatalf("new writer did not overwrite stale lease: err=%v data=%q", err, string(rawLease2))
	}
	if err := json.Unmarshal(rawLease2, &lease1); err != nil || lease1.PID != os.Getpid() {
		t.Fatalf("replacement lease invalid: err=%v lease=%+v", err, lease1)
	}
	if err := r2.Close(); err != nil {
		t.Fatal(err)
	}

	// An unsafe lease symlink fails closed and releases the lock/registry.
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "outside-lease-target")
		if err := os.WriteFile(target, []byte("outside"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, leasePath); err != nil {
			t.Fatal(err)
		}
		if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrUnsafeStoragePath) {
			t.Fatalf("expected ErrUnsafeStoragePath for symlinked lease, got %v", err)
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "outside" {
			t.Fatalf("lease symlink target modified: err=%v data=%q", err, string(data))
		}
		if err := os.Remove(leasePath); err != nil {
			t.Fatal(err)
		}
		r3, err := flightrecorder.Open(flightrecorder.Config{Dir: dir})
		if err != nil {
			t.Fatalf("lock/registry not released after failed Open: %v", err)
		}
		_ = r3.Close()
	}
}

func TestFlightRecorderDualHandleAndCorruptManifest(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "dual")
	r1, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, FsyncPolicy: flightrecorder.FsyncEveryEntry})
	if err != nil {
		t.Fatal(err)
	}

	// A second live writer must be rejected while r1 owns the directory.
	if r2, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, FsyncPolicy: flightrecorder.FsyncEveryEntry}); !errors.Is(err, flightrecorder.ErrWriterActive) {
		t.Fatalf("expected ErrWriterActive for second live handle (r2=%v), got %v", r2, err)
	}

	for i := 1; i <= 10; i++ {
		if _, err := r1.RecordInput(t.Context(), testInput(i)); err != nil {
			t.Fatalf("r1 record %d: %v", i, err)
		}
	}
	if err := r1.Close(); err != nil {
		t.Fatal(err)
	}
	r3, err := flightrecorder.Open(flightrecorder.Config{Dir: dir})
	if err != nil {
		t.Fatalf("fresh open after closing exclusive handle failed: %v", err)
	}
	st3, _ := r3.Status()
	_ = r3.Close()
	if st3.HeadSequence != 10 {
		t.Fatalf("expected 10 sequential entries after exclusive reopen, got %d", st3.HeadSequence)
	}

	// Corrupt manifest anchor hash must fail closed with ErrCorruptEvidence.
	badDir := filepath.Join(t.TempDir(), "badmanifest")
	rb, err := flightrecorder.Open(flightrecorder.Config{Dir: badDir})
	if err != nil {
		t.Fatal(err)
	}
	_ = rb.Close()
	badManifest := []byte("{\"schema_version\":1,\"pruned_through_sequence\":5,\"pruned_anchor_entry_hash\":\"bad\",\"pruned_anchor_receipt_hash\":\"bad\"}\n")
	if err := os.WriteFile(filepath.Join(badDir, "manifest.json"), badManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: badDir}); !errors.Is(err, flightrecorder.ErrCorruptEvidence) {
		t.Fatalf("expected ErrCorruptEvidence for invalid manifest anchor hashes, got %v", err)
	}
}
