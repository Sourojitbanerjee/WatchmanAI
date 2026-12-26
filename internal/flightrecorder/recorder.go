// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package flightrecorder

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// FsyncEveryEntry syncs every appended entry before returning durability success.
	FsyncEveryEntry = "every_entry"
	// FsyncCheckpoint syncs on checkpoints, segment rotations, and Close.
	FsyncCheckpoint = "checkpoint"
	// FsyncNone relies on OS page cache buffering (lowest durability guarantee).
	FsyncNone = "none"

	defaultMaxEntriesPerFile  = 10000
	defaultCheckpointInterval = 1000
	defaultRetentionDays      = 30
	defaultMaxStorageBytes    = int64(100 * 1024 * 1024)
	maxSegmentReadBytes       = int64(64 * 1024 * 1024)
	manifestFilename          = "manifest.json"
	checkpointsFilename       = "checkpoints.jsonl"
	lockFilename              = "recorder.lock"
	leaseFilename             = "recorder.lease"
	leaseSchemaVersion        = 1
	segmentsDirName           = "segments"
)

var segmentNameRe = regexp.MustCompile(`^seg-([0-9]{6})\.jsonl$`)

var activeWriterRegistry = struct {
	sync.Mutex
	owners map[string]string
}{owners: make(map[string]string)}

func canonicalWriterKey(dir string) string {
	clean := filepath.Clean(dir)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return resolved
	}
	return clean
}

func registerActiveWriter(key, ownerID string) error {
	activeWriterRegistry.Lock()
	defer activeWriterRegistry.Unlock()
	if existing, ok := activeWriterRegistry.owners[key]; ok {
		return fmt.Errorf("%w: %s is already owned in this process by writer %s", ErrWriterActive, key, existing)
	}
	activeWriterRegistry.owners[key] = ownerID
	return nil
}

func unregisterActiveWriter(key, ownerID string) {
	activeWriterRegistry.Lock()
	defer activeWriterRegistry.Unlock()
	if activeWriterRegistry.owners[key] == ownerID {
		delete(activeWriterRegistry.owners, key)
	}
}

func newWriterOwnerID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate recorder writer id: %w", err)
	}
	return "writer_" + hex.EncodeToString(raw[:]), nil
}

// writerLease is diagnostic metadata only. Ownership is always decided by the
// held OS file lock and the in-process active-writer registry; lease contents
// and timestamps are never trusted for mutual exclusion or stale-owner breaking.
type writerLease struct {
	SchemaVersion  int    `json:"schema_version"`
	OwnerID        string `json:"owner_id"`
	PID            int    `json:"pid"`
	Hostname       string `json:"hostname,omitempty"`
	StartedAtUTC   string `json:"started_at_utc"`
	LockAuthority  string `json:"lock_authority"`
	LeaseAuthority string `json:"lease_authority"`
}

// Config configures a durable tamper-evident Recorder.
type Config struct {
	Dir                string
	SigningKeyPath     string
	SigningKey         ed25519.PrivateKey
	CheckpointInterval int
	SignCheckpoints    bool
	MaxEntriesPerFile  int
	RetentionDays      int
	MaxStorageBytes    int64
	FsyncPolicy        string
	Scanner            *scanner.Scanner
	Now                func() time.Time

	// Fault injection hooks for unit tests simulating I/O or fsync failures.
	WriteHook func([]byte) error
	SyncHook  func() error
}

// StatusSnapshot summarizes the live health, capacity, and chain head of a Recorder.
type StatusSnapshot struct {
	Dir               string `json:"dir"`
	NextSequence      uint64 `json:"next_sequence"`
	HeadSequence      uint64 `json:"head_sequence"`
	HeadEntryHash     string `json:"head_entry_hash"`
	HeadReceiptHash   string `json:"head_receipt_hash"`
	SegmentCount      int    `json:"segment_count"`
	ActiveSegment     string `json:"active_segment"`
	TotalStorageBytes int64  `json:"total_storage_bytes"`
	MaxStorageBytes   int64  `json:"max_storage_bytes"`
	RetentionDays     int    `json:"retention_days"`
	FsyncPolicy       string `json:"fsync_policy"`
	SigningEnabled    bool   `json:"signing_enabled"`
	KeyFingerprint    string `json:"key_fingerprint,omitempty"`
}

type segmentInfo struct {
	num         int
	name        string
	path        string
	size        int64
	entryCount  int
	oldestEntry time.Time
	newestEntry time.Time
}

// Recorder maintains an append-only, hash-chained flight-recorder directory.
type Recorder struct {
	mu      sync.Mutex
	closed  bool
	cfg     Config
	privKey ed25519.PrivateKey
	keyFP   string

	dir         string
	segmentsDir string
	lockPath    string
	leasePath   string
	writerKey   string
	ownerID     string
	lock        *advisoryLock

	manifest        Manifest
	segments        []segmentInfo
	lastSegmentNum  int
	activeFile      *os.File
	nextSeq         uint64
	prevEntryHash   string
	prevReceiptHash string
	totalBytes      int64
	now             func() time.Time
}

// Open initializes or safely resumes a flight-recorder directory at cfg.Dir.
// Open refuses symlinks, unsafe permissions, truncated tails, broken hash chains,
// duplicate/gapped sequence numbers, and missing segment predecessors.
func Open(cfg Config) (*Recorder, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, fmt.Errorf("%w: evidence dir required", ErrUnsafeStoragePath)
	}
	if cfg.MaxEntriesPerFile <= 0 {
		cfg.MaxEntriesPerFile = defaultMaxEntriesPerFile
	}
	if cfg.CheckpointInterval <= 0 {
		cfg.CheckpointInterval = defaultCheckpointInterval
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = defaultRetentionDays
	}
	if cfg.MaxStorageBytes <= 0 {
		cfg.MaxStorageBytes = defaultMaxStorageBytes
	}
	if cfg.FsyncPolicy == "" {
		cfg.FsyncPolicy = FsyncEveryEntry
	}
	switch cfg.FsyncPolicy {
	case FsyncEveryEntry, FsyncCheckpoint, FsyncNone:
	default:
		return nil, fmt.Errorf("flightrecorder: invalid fsync_policy %q", cfg.FsyncPolicy)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var priv ed25519.PrivateKey
	var keyFP string
	if len(cfg.SigningKey) > 0 {
		if err := signing.ValidatePrivateKeyConsistency(cfg.SigningKey); err != nil {
			return nil, fmt.Errorf("flightrecorder signing key: %w", err)
		}
		priv = cfg.SigningKey
	} else if cfg.SigningKeyPath != "" {
		loaded, err := signing.LoadPrivateKeyFileForPurposeStrict(cfg.SigningKeyPath, signing.PurposeReceiptSigning)
		if err != nil {
			return nil, fmt.Errorf("flightrecorder load signing key: %w", err)
		}
		priv = loaded
	}
	if len(priv) > 0 {
		pub, _ := priv.Public().(ed25519.PublicKey)
		fp, err := signing.Fingerprint(pub)
		if err != nil {
			return nil, err
		}
		keyFP = fp
	}

	dir := filepath.Clean(cfg.Dir)
	if err := ensureSafeDir(dir); err != nil {
		return nil, err
	}
	segDir := filepath.Join(dir, segmentsDirName)
	if err := ensureSafeDir(segDir); err != nil {
		return nil, err
	}

	writerKey := canonicalWriterKey(dir)
	ownerID, err := newWriterOwnerID()
	if err != nil {
		return nil, err
	}
	if err := registerActiveWriter(writerKey, ownerID); err != nil {
		return nil, err
	}
	keepRegistration := false
	defer func() {
		if !keepRegistration {
			unregisterActiveWriter(writerKey, ownerID)
		}
	}()

	lockPath := filepath.Join(dir, lockFilename)
	flock, err := acquireFileLock(lockPath)
	if err != nil {
		return nil, err
	}
	keepLock := false
	defer func() {
		if !keepLock {
			flock.release()
		}
	}()

	rec := &Recorder{
		cfg:         cfg,
		privKey:     priv,
		keyFP:       keyFP,
		dir:         dir,
		segmentsDir: segDir,
		lockPath:    lockPath,
		leasePath:   filepath.Join(dir, leaseFilename),
		writerKey:   writerKey,
		ownerID:     ownerID,
		lock:        flock,
		now:         nowFn,
	}
	if err := rec.reloadStateLocked(); err != nil {
		return nil, err
	}
	// Write diagnostics only after ownership is established. A stale lease from
	// a crashed writer is simply replaced; its timestamps never decide ownership.
	if err := rec.writeLeaseLocked(); err != nil {
		return nil, err
	}
	keepRegistration = true
	keepLock = true
	return rec, nil
}

func (r *Recorder) writeLeaseLocked() error {
	if err := validateReplaceableMetadataPath(r.leasePath); err != nil {
		return err
	}
	host, _ := os.Hostname()
	lease := writerLease{
		SchemaVersion:  leaseSchemaVersion,
		OwnerID:        r.ownerID,
		PID:            os.Getpid(),
		Hostname:       host,
		StartedAtUTC:   r.now().UTC().Format(time.RFC3339Nano),
		LockAuthority:  "os_file_lock",
		LeaseAuthority: "diagnostic_only",
	}
	raw, err := json.MarshalIndent(lease, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := atomicfile.Write(r.leasePath, raw, 0o600); err != nil {
		return fmt.Errorf("write recorder writer lease: %w", err)
	}
	return nil
}

// reloadStateLocked validates the entire existing chain on disk without silently repairing corruption.
func (r *Recorder) reloadStateLocked() error {
	manifestPath := filepath.Join(r.dir, manifestFilename)
	r.manifest = Manifest{SchemaVersion: CurrentEntrySchemaVersion}
	if _, err := os.Lstat(manifestPath); err == nil {
		data, rerr := readSafeFile(manifestPath, maxEntryBytes)
		if rerr != nil {
			return fmt.Errorf("%w: read manifest: %v", ErrCorruptEvidence, rerr)
		}
		var m Manifest
		if uerr := jsonscan.DecodeStrict(data, &m); uerr != nil || m.SchemaVersion != CurrentEntrySchemaVersion {
			return fmt.Errorf("%w: invalid manifest", ErrCorruptEvidence)
		}
		if m.PrunedThroughSequence > 0 {
			if _, _, err := signing.ParseFingerprint(m.PrunedAnchorEntryHash); err != nil {
				return fmt.Errorf("%w: invalid manifest anchor entry hash", ErrCorruptEvidence)
			}
			if _, _, err := signing.ParseFingerprint(m.PrunedAnchorReceiptHash); err != nil {
				return fmt.Errorf("%w: invalid manifest anchor receipt hash", ErrCorruptEvidence)
			}
		}
		r.manifest = m
	} else if !os.IsNotExist(err) {
		return err
	}

	entries, err := os.ReadDir(r.segmentsDir)
	if err != nil {
		return err
	}
	var segs []segmentInfo
	for _, de := range entries {
		name := de.Name()
		m := segmentNameRe.FindStringSubmatch(name)
		if m == nil {
			return fmt.Errorf("%w: unexpected artifact %q inside segments directory", ErrCorruptEvidence, name)
		}
		num, _ := strconv.Atoi(m[1])
		fullPath := filepath.Join(r.segmentsDir, name)
		linfo, lerr := os.Lstat(fullPath)
		if lerr != nil {
			return lerr
		}
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: segment %q must be a regular non-symlink file", ErrUnsafeStoragePath, name)
		}
		segs = append(segs, segmentInfo{
			num:  num,
			name: name,
			path: fullPath,
			size: linfo.Size(),
		})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].num < segs[j].num })

	r.nextSeq = 1
	r.prevEntryHash = GenesisEntryHash
	r.prevReceiptHash = receipt.GenesisReceiptHash
	r.totalBytes = 0

	if r.manifest.PrunedThroughSequence > 0 {
		r.nextSeq = r.manifest.PrunedThroughSequence + 1
		r.prevEntryHash = r.manifest.PrunedAnchorEntryHash
		r.prevReceiptHash = r.manifest.PrunedAnchorReceiptHash
	}

	for idx := range segs {
		if idx > 0 && segs[idx].num != segs[idx-1].num+1 {
			return fmt.Errorf("%w: missing segment between %s and %s", ErrCorruptEvidence, segs[idx-1].name, segs[idx].name)
		}
		raw, rerr := readSafeFile(segs[idx].path, maxSegmentReadBytes)
		if rerr != nil {
			return fmt.Errorf("%w: read %s: %w", ErrUnsafeStoragePath, segs[idx].name, rerr)
		}
		segs[idx].size = int64(len(raw))
		r.totalBytes += int64(len(raw))

		if err := r.validateSegmentBytes(segs[idx].name, raw, &segs[idx]); err != nil {
			return err
		}
	}
	if st, serr := os.Lstat(manifestPath); serr == nil {
		r.totalBytes += st.Size()
	}
	cpPath := filepath.Join(r.dir, checkpointsFilename)
	if st, serr := os.Lstat(cpPath); serr == nil {
		r.totalBytes += st.Size()
	}

	r.segments = segs
	r.lastSegmentNum = 0
	if len(segs) > 0 {
		r.lastSegmentNum = segs[len(segs)-1].num
	}
	return nil
}

func (r *Recorder) validateSegmentBytes(segName string, raw []byte, info *segmentInfo) error {
	if len(raw) == 0 {
		return nil
	}
	br := bufio.NewReader(bytes.NewReader(raw))
	lineNum := 0
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			if !strings.HasSuffix(string(line), "\n") {
				return fmt.Errorf("%w: truncated trailing entry in %s at line %d (missing newline)", ErrCorruptEvidence, segName, lineNum)
			}
			entry, derr := DecodeEntryStrict(line)
			if derr != nil {
				return fmt.Errorf("%w: %s line %d: %v", ErrCorruptEvidence, segName, lineNum, derr)
			}
			if entry.Sequence != r.nextSeq {
				return fmt.Errorf("%w: %s line %d sequence=%d want=%d", ErrCorruptEvidence, segName, lineNum, entry.Sequence, r.nextSeq)
			}
			if entry.PrevEntryHash != r.prevEntryHash {
				return fmt.Errorf("%w: %s line %d prev_entry_hash mismatch", ErrCorruptEvidence, segName, lineNum)
			}
			if entry.Receipt.PrevReceiptHash != r.prevReceiptHash {
				return fmt.Errorf("%w: %s line %d prev_receipt_hash mismatch", ErrCorruptEvidence, segName, lineNum)
			}
			ts, _ := time.Parse(time.RFC3339Nano, entry.Timestamp)
			if info.oldestEntry.IsZero() || ts.Before(info.oldestEntry) {
				info.oldestEntry = ts
			}
			if info.newestEntry.IsZero() || ts.After(info.newestEntry) {
				info.newestEntry = ts
			}
			info.entryCount++
			r.nextSeq++
			r.prevEntryHash = entry.EntryHash
			r.prevReceiptHash = entry.Receipt.ReceiptHash
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("%w: %s read failure: %v", ErrCorruptEvidence, segName, err)
		}
	}
	return nil
}

// RecordInput builds a sanitized receipt from in, signs it if configured, and
// durably appends it as the next chained flight-recorder entry.
func (r *Recorder) RecordInput(ctx context.Context, in receipt.BuildInput) (Entry, error) {
	if r == nil {
		return Entry{}, ErrClosed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Entry{}, ErrClosed
	}

	if err := r.syncHeadFromDiskLocked(); err != nil {
		return Entry{}, err
	}

	if in.Scanner == nil && r.cfg.Scanner != nil {
		in.Scanner = r.cfg.Scanner
	}
	in.PrevReceiptHash = r.prevReceiptHash
	rec, err := receipt.Build(ctx, in)
	if err != nil {
		return Entry{}, err
	}
	if len(r.privKey) > 0 {
		if err := receipt.Sign(&rec, r.privKey); err != nil {
			return Entry{}, err
		}
	}
	return r.appendReceiptLocked(rec)
}

// AppendSignedReceipt verifies and appends an already-built (and optionally already-signed)
// receipt into the chain after binding PrevReceiptHash continuity cleanly if unsigned,
// or verifying PrevReceiptHash == r.prevReceiptHash if pre-signed.
func (r *Recorder) AppendReceipt(rec receipt.Receipt) (Entry, error) {
	if r == nil {
		return Entry{}, ErrClosed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Entry{}, ErrClosed
	}

	if err := r.syncHeadFromDiskLocked(); err != nil {
		return Entry{}, err
	}
	if !rec.IsSigned() {
		rec.PrevReceiptHash = r.prevReceiptHash
		if err := rec.Rehash(); err != nil {
			return Entry{}, err
		}
		if len(r.privKey) > 0 {
			if err := receipt.Sign(&rec, r.privKey); err != nil {
				return Entry{}, err
			}
		}
	} else if rec.PrevReceiptHash != r.prevReceiptHash {
		return Entry{}, fmt.Errorf("%w: signed receipt prev_receipt_hash %s != chain head %s", ErrCorruptEvidence, rec.PrevReceiptHash, r.prevReceiptHash)
	}
	if err := rec.ValidateStructure(); err != nil {
		return Entry{}, err
	}
	return r.appendReceiptLocked(rec)
}

func (r *Recorder) syncHeadFromDiskLocked() error {
	// If no segments tracked or another handle wrote new segments/entries externally,
	// detect and reload state cleanly before allocating the next sequence number.
	entries, err := os.ReadDir(r.segmentsDir)
	if err != nil {
		return err
	}
	var diskSegCount int
	var diskMaxName string
	var diskMaxSize int64
	for _, de := range entries {
		name := de.Name()
		if !segmentNameRe.MatchString(name) {
			return fmt.Errorf("%w: unexpected file %q in segments directory", ErrCorruptEvidence, name)
		}
		diskSegCount++
		if name > diskMaxName {
			diskMaxName = name
			if info, serr := de.Info(); serr == nil {
				diskMaxSize = info.Size()
			}
		}
	}
	if diskSegCount != len(r.segments) {
		r.closeActiveFileLocked()
		return r.reloadStateLocked()
	}
	if len(r.segments) > 0 {
		last := r.segments[len(r.segments)-1]
		if last.name != diskMaxName || last.size != diskMaxSize {
			r.closeActiveFileLocked()
			return r.reloadStateLocked()
		}
	}
	return nil
}

func (r *Recorder) appendReceiptLocked(rec receipt.Receipt) (Entry, error) {
	entry, err := NewEntry(r.nextSeq, r.prevEntryHash, rec)
	if err != nil {
		return Entry{}, err
	}
	lineBytes, err := entry.MarshalJSONLine()
	if err != nil {
		return Entry{}, err
	}

	needRotate := len(r.segments) == 0 || r.segments[len(r.segments)-1].entryCount >= r.cfg.MaxEntriesPerFile
	if err := r.ensureStorageCapacityLocked(int64(len(lineBytes)), needRotate); err != nil {
		return Entry{}, err
	}
	if needRotate {
		if err := r.rotateSegmentLocked(); err != nil {
			return Entry{}, err
		}
	}

	activeSeg := &r.segments[len(r.segments)-1]
	f, err := r.ensureActiveFileLocked(activeSeg.path)
	if err != nil {
		return Entry{}, err
	}

	if r.cfg.WriteHook != nil {
		if herr := r.cfg.WriteHook(lineBytes); herr != nil {
			return Entry{}, fmt.Errorf("durable evidence write failed: %w", herr)
		}
	}

	preStat, serr := f.Stat()
	if serr != nil {
		return Entry{}, fmt.Errorf("stat active segment: %w", serr)
	}
	preSize := preStat.Size()

	n, werr := f.Write(lineBytes)
	if werr != nil || n != len(lineBytes) {
		if werr == nil {
			werr = io.ErrShortWrite
		}
		// Roll back partial incomplete tail inside our exclusive lock so segment
		// does not hold an un-newline-terminated fragment after failed write.
		_ = f.Truncate(preSize)
		_ = f.Sync()
		return Entry{}, fmt.Errorf("write evidence entry: %w", werr)
	}

	needSync := r.cfg.FsyncPolicy == FsyncEveryEntry ||
		(r.cfg.FsyncPolicy == FsyncCheckpoint && r.nextSeq%uint64(r.cfg.CheckpointInterval) == 0)
	if needSync {
		if r.cfg.SyncHook != nil {
			if shErr := r.cfg.SyncHook(); shErr != nil {
				_ = f.Truncate(preSize)
				return Entry{}, fmt.Errorf("sync evidence entry: %w", shErr)
			}
		}
		if syncErr := f.Sync(); syncErr != nil {
			_ = f.Truncate(preSize)
			return Entry{}, fmt.Errorf("fsync evidence entry: %w", syncErr)
		}
	}

	ts, _ := time.Parse(time.RFC3339Nano, entry.Timestamp)
	if activeSeg.oldestEntry.IsZero() || ts.Before(activeSeg.oldestEntry) {
		activeSeg.oldestEntry = ts
	}
	if activeSeg.newestEntry.IsZero() || ts.After(activeSeg.newestEntry) {
		activeSeg.newestEntry = ts
	}
	activeSeg.entryCount++
	activeSeg.size += int64(len(lineBytes))
	r.totalBytes += int64(len(lineBytes))
	r.nextSeq++
	r.prevEntryHash = entry.EntryHash
	r.prevReceiptHash = entry.Receipt.ReceiptHash

	if entry.Sequence%uint64(r.cfg.CheckpointInterval) == 0 {
		if err := r.writeCheckpointLocked(entry, activeSeg.name); err != nil {
			return entry, fmt.Errorf("write checkpoint: %w", err)
		}
	}
	return entry, nil
}

func (r *Recorder) ensureActiveFileLocked(segPath string) (*os.File, error) {
	if r.activeFile != nil {
		return r.activeFile, nil
	}
	f, err := openSafeFile(segPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	r.activeFile = f
	return f, nil
}

func (r *Recorder) closeActiveFileLocked() {
	if r.activeFile != nil {
		if r.cfg.FsyncPolicy != FsyncNone {
			_ = r.activeFile.Sync()
		}
		_ = r.activeFile.Close()
		r.activeFile = nil
	}
}

func (r *Recorder) rotateSegmentLocked() error {
	r.closeActiveFileLocked()
	nextNum := r.lastSegmentNum + 1
	if len(r.segments) > 0 && r.segments[len(r.segments)-1].num >= nextNum {
		nextNum = r.segments[len(r.segments)-1].num + 1
	}
	name := fmt.Sprintf("seg-%06d.jsonl", nextNum)
	segPath := filepath.Join(r.segmentsDir, name)
	f, err := openSafeFile(segPath, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create segment %s: %w", name, err)
	}
	if r.cfg.FsyncPolicy != FsyncNone {
		_ = syncDirectory(r.segmentsDir)
	}
	r.activeFile = f
	r.lastSegmentNum = nextNum
	r.segments = append(r.segments, segmentInfo{
		num:  nextNum,
		name: name,
		path: segPath,
	})
	return nil
}

func (r *Recorder) ensureStorageCapacityLocked(needed int64, rotatingOutActive bool) error {
	cutoff := r.now().UTC().Add(-time.Duration(r.cfg.RetentionDays) * 24 * time.Hour)
	for r.totalBytes+needed > r.cfg.MaxStorageBytes {
		if len(r.segments) == 0 {
			return fmt.Errorf("%w: total=%d need=%d max=%d", ErrStorageExhausted, r.totalBytes, needed, r.cfg.MaxStorageBytes)
		}
		if len(r.segments) == 1 && !rotatingOutActive {
			return fmt.Errorf("%w: active segment %s cannot be pruned while still receiving entries", ErrStorageExhausted, r.segments[0].name)
		}
		oldest := r.segments[0]
		if len(r.segments) == 1 && r.segments[0].entryCount < r.cfg.MaxEntriesPerFile {
			return fmt.Errorf("%w: active segment %s is not sealed", ErrStorageExhausted, oldest.name)
		}
		if oldest.newestEntry.IsZero() || oldest.newestEntry.After(cutoff) {
			return fmt.Errorf("%w: oldest sealed segment %s is within %d-day retention window", ErrStorageExhausted, oldest.name, r.cfg.RetentionDays)
		}
		// Compute anchor from last entry of oldest before deleting it so retention is explicit.
		raw, err := readSafeFile(oldest.path, maxSegmentReadBytes)
		if err != nil {
			return fmt.Errorf("%w: read expiring segment %s: %v", ErrCorruptEvidence, oldest.name, err)
		}
		var lastEntry Entry
		br := bufio.NewReader(bytes.NewReader(raw))
		for {
			line, lerr := br.ReadBytes('\n')
			if len(line) > 0 {
				lastEntry, err = DecodeEntryStrict(line)
				if err != nil {
					return fmt.Errorf("%w: %s: %v", ErrCorruptEvidence, oldest.name, err)
				}
			}
			if errors.Is(lerr, io.EOF) {
				break
			}
			if lerr != nil {
				return lerr
			}
		}
		if lastEntry.Sequence == 0 {
			return fmt.Errorf("%w: empty expiring segment %s", ErrCorruptEvidence, oldest.name)
		}

		nextManifest := Manifest{
			SchemaVersion:           CurrentEntrySchemaVersion,
			PrunedThroughSequence:   lastEntry.Sequence,
			PrunedAnchorEntryHash:   lastEntry.EntryHash,
			PrunedAnchorReceiptHash: lastEntry.Receipt.ReceiptHash,
			LastPrunedAt:            r.now().UTC().Format(time.RFC3339Nano),
		}
		mb, merr := json.MarshalIndent(nextManifest, "", "  ")
		if merr != nil {
			return merr
		}
		mb = append(mb, '\n')
		manifestPath := filepath.Join(r.dir, manifestFilename)
		if err := atomicfile.Write(manifestPath, mb, 0o600); err != nil {
			return err
		}
		if err := os.Remove(oldest.path); err != nil {
			return err
		}
		r.manifest = nextManifest
		r.totalBytes -= oldest.size
		r.segments = r.segments[1:]
	}
	return nil
}

func (r *Recorder) writeCheckpointLocked(entry Entry, segName string) error {
	cp := Checkpoint{
		SchemaVersion: CurrentEntrySchemaVersion,
		Sequence:      entry.Sequence,
		EntryHash:     entry.EntryHash,
		ReceiptHash:   entry.Receipt.ReceiptHash,
		SegmentFile:   segName,
		Timestamp:     r.now().UTC().Format(time.RFC3339Nano),
	}
	if len(r.privKey) > 0 && r.cfg.SignCheckpoints {
		cp.SigningAlg = receipt.SigningAlgEd25519
		cp.SigningKeyPurpose = string(signing.PurposeReceiptSigning)
		cp.SigningKeyFingerprint = r.keyFP
		preimage, err := cp.CheckpointPreimage()
		if err != nil {
			return err
		}
		sig, err := signing.SignBytes(preimage, r.privKey)
		if err != nil {
			return err
		}
		cp.Signature = base64.StdEncoding.EncodeToString(sig)
	}
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	cpPath := filepath.Join(r.dir, checkpointsFilename)
	f, err := openSafeFile(cpPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	preSize := int64(0)
	if st, serr := f.Stat(); serr == nil {
		preSize = st.Size()
	}
	n, err := f.Write(line)
	if err != nil || n != len(line) {
		if err == nil {
			err = io.ErrShortWrite
		}
		_ = f.Truncate(preSize)
		_ = f.Sync()
		return err
	}
	if r.cfg.FsyncPolicy != FsyncNone {
		if err := f.Sync(); err != nil {
			_ = f.Truncate(preSize)
			return err
		}
	}
	r.totalBytes += int64(len(line))
	return nil
}

// Status returns a snapshot of the Recorder's current chain and storage metrics.
func (r *Recorder) Status() (StatusSnapshot, error) {
	if r == nil {
		return StatusSnapshot{}, ErrClosed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return StatusSnapshot{}, ErrClosed
	}
	active := ""
	if len(r.segments) > 0 {
		active = r.segments[len(r.segments)-1].name
	}
	return StatusSnapshot{
		Dir:               r.dir,
		NextSequence:      r.nextSeq,
		HeadSequence:      r.nextSeq - 1,
		HeadEntryHash:     r.prevEntryHash,
		HeadReceiptHash:   r.prevReceiptHash,
		SegmentCount:      len(r.segments),
		ActiveSegment:     active,
		TotalStorageBytes: r.totalBytes,
		MaxStorageBytes:   r.cfg.MaxStorageBytes,
		RetentionDays:     r.cfg.RetentionDays,
		FsyncPolicy:       r.cfg.FsyncPolicy,
		SigningEnabled:    len(r.privKey) > 0,
		KeyFingerprint:    r.keyFP,
	}, nil
}

// Close flushes, syncs according to policy, and closes active file handles.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	r.closeActiveFileLocked()
	if r.leasePath != "" {
		_ = os.Remove(r.leasePath)
	}
	if r.lock != nil {
		r.lock.release()
		r.lock = nil
	}
	if r.writerKey != "" && r.ownerID != "" {
		unregisterActiveWriter(r.writerKey, r.ownerID)
	}
	return nil
}
