// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package evidence implements Watchman's offline, independent verification
// engine and structured JSON/JSONL audit exporters.
package evidence

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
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

	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/secperm"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// Status represents the explicit offline verification classification of Watchman evidence.
type Status string

const (
	StatusValid       Status = "VALID"
	StatusInvalid     Status = "INVALID"
	StatusIncomplete  Status = "INCOMPLETE"
	StatusUntrusted   Status = "UNTRUSTED"
	StatusUnsupported Status = "UNSUPPORTED"
)

const (
	maxVerifyFileBytes = int64(64 * 1024 * 1024)
	maxManifestBytes   = int64(1024 * 1024)
)

var segFileRe = regexp.MustCompile(`^seg-([0-9]{6})\.jsonl$`)

// VerifyOptions configures offline verification behavior.
type VerifyOptions struct {
	TrustedPublicKeys []ed25519.PublicKey
	RequireSignature  bool
	StrictPermissions bool
}

// Anomaly describes a single concrete structural, chain, trust, or cryptographic finding.
type Anomaly struct {
	Status   Status `json:"status"`
	Kind     string `json:"kind"`
	Location string `json:"location,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// VerifiedEvent pairs a decoded receipt/entry with its individual verification state.
type VerifiedEvent struct {
	Sequence           uint64          `json:"sequence,omitempty"`
	EntryHash          string          `json:"entry_hash,omitempty"`
	Segment            string          `json:"segment,omitempty"`
	AuthenticityStatus Status          `json:"authenticity_status"`
	CryptographicValid bool            `json:"cryptographic_valid"`
	Receipt            receipt.Receipt `json:"receipt"`
}

// Result contains the complete offline verification outcome distinguishing
// hash-chain integrity from Ed25519 cryptographic authenticity.
type Result struct {
	Status                 Status          `json:"status"`
	Summary                string          `json:"summary"`
	SourcePath             string          `json:"source_path"`
	TargetKind             string          `json:"target_kind"` // "directory", "segment", "receipt"
	ChainChecked           bool            `json:"chain_checked"`
	ChainIntact            bool            `json:"chain_intact"`
	AuthenticityVerified   bool            `json:"authenticity_verified"`
	TrustedKeyFingerprints []string        `json:"trusted_key_fingerprints,omitempty"`
	SignerFingerprints     []string        `json:"signer_fingerprints,omitempty"`
	TotalEvents            int             `json:"total_events"`
	VerifiedEvents         int             `json:"verified_events"`
	UnverifiedEvents       int             `json:"unverified_events"`
	InvalidEvents          int             `json:"invalid_events"`
	ChainBreaks            int             `json:"chain_breaks"`
	FirstSequence          uint64          `json:"first_sequence,omitempty"`
	LastSequence           uint64          `json:"last_sequence,omitempty"`
	PrunedThroughSequence  uint64          `json:"pruned_through_sequence,omitempty"`
	StartTime              string          `json:"start_time,omitempty"`
	EndTime                string          `json:"end_time,omitempty"`
	Anomalies              []Anomaly       `json:"anomalies,omitempty"`
	Events                 []VerifiedEvent `json:"events,omitempty"`
}

func statusSeverity(s Status) int {
	switch s {
	case StatusInvalid:
		return 5
	case StatusUntrusted:
		return 4
	case StatusUnsupported:
		return 3
	case StatusIncomplete:
		return 2
	case StatusValid:
		return 1
	default:
		return 5
	}
}

func (r *Result) escalate(s Status, kind, loc string, seq uint64, line int, msg string) {
	if statusSeverity(s) > statusSeverity(r.Status) {
		r.Status = s
	}
	r.Anomalies = append(r.Anomalies, Anomaly{
		Status:   s,
		Kind:     kind,
		Location: loc,
		Sequence: seq,
		Line:     line,
		Message:  msg,
	})
}

// VerifyPath performs independent offline verification on a flight-recorder directory,
// a single JSONL segment file, or a standalone receipt JSON file.
func VerifyPath(path string, opts VerifyOptions) (Result, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	res := Result{
		Status:     StatusValid,
		SourcePath: clean,
	}
	for _, pub := range opts.TrustedPublicKeys {
		if fp, err := signing.Fingerprint(pub); err == nil {
			res.TrustedKeyFingerprints = appendUnique(res.TrustedKeyFingerprints, fp)
		}
	}
	if clean == "" || clean == "." && path == "" {
		res.escalate(StatusInvalid, "invalid_path", "", 0, 0, "evidence path is required")
		res.finalize()
		return res, nil
	}

	info, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			res.escalate(StatusIncomplete, "missing_path", clean, 0, 0, fmt.Sprintf("evidence path %q does not exist", clean))
		} else {
			res.escalate(StatusInvalid, "stat_error", clean, 0, 0, err.Error())
		}
		res.finalize()
		return res, nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		res.escalate(StatusInvalid, "symlink_rejected", clean, 0, 0, fmt.Sprintf("symlink %q refused during verification", clean))
		res.finalize()
		return res, nil
	}
	if info.IsDir() {
		res.TargetKind = "directory"
		res.ChainChecked = true
		res.ChainIntact = true
		verifyDirectory(&res, clean, opts)
		res.finalize()
		return res, nil
	}
	if !info.Mode().IsRegular() {
		res.escalate(StatusInvalid, "non_regular_file", clean, 0, 0, fmt.Sprintf("%q is not a regular file", clean))
		res.finalize()
		return res, nil
	}

	raw, rerr := readBoundedForVerify(clean, maxVerifyFileBytes, opts.StrictPermissions)
	if rerr != nil {
		res.escalate(StatusInvalid, "unsafe_file", clean, 0, 0, rerr.Error())
		res.finalize()
		return res, nil
	}

	VerifyBytesInto(&res, clean, raw, opts)
	return res, nil
}

// VerifyBytes verifies raw standalone receipt JSON or JSONL segment bytes cleanly offline.
func VerifyBytes(label string, raw []byte, opts VerifyOptions) Result {
	res := Result{
		Status:     StatusValid,
		SourcePath: label,
	}
	for _, pub := range opts.TrustedPublicKeys {
		if fp, err := signing.Fingerprint(pub); err == nil {
			res.TrustedKeyFingerprints = appendUnique(res.TrustedKeyFingerprints, fp)
		}
	}
	VerifyBytesInto(&res, label, raw, opts)
	return res
}

// VerifyBytesInto classifies and verifies raw bytes as either a single Receipt or a JSONL segment.
func VerifyBytesInto(res *Result, label string, raw []byte, opts VerifyOptions) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		res.TargetKind = "segment"
		res.ChainChecked = true
		res.ChainIntact = false
		res.escalate(StatusIncomplete, "empty_evidence", label, 0, 0, "evidence file contains no entries")
		res.finalize()
		return
	}

	if looksLikeReceiptObject(raw) {
		res.TargetKind = "receipt"
		res.ChainChecked = false
		verifyStandaloneReceipt(res, label, raw, opts)
		res.finalize()
		return
	}

	res.TargetKind = "segment"
	res.ChainChecked = true
	res.ChainIntact = true
	state := &chainState{
		startExpectedSeq: 1,
		expectedSeq:      1,
		prevEntryHash:    flightrecorder.GenesisEntryHash,
		prevReceiptHash:  receipt.GenesisReceiptHash,
	}
	verifySegmentBytes(res, label, raw, state, true, opts)
	if state.seenAny && res.FirstSequence > 1 {
		res.escalate(StatusIncomplete, "partial_segment", label, res.FirstSequence, 1,
			fmt.Sprintf("standalone segment starts at sequence %d without genesis sequence 1", res.FirstSequence))
	}
	if !state.seenAny && res.Status == StatusValid {
		res.ChainIntact = false
		res.escalate(StatusIncomplete, "empty_evidence", label, 0, 0, "segment contains no entries")
	}
	res.finalize()
}

func looksLikeReceiptObject(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || bytes.ContainsRune(trimmed, '\n') {
		return false
	}
	var probe struct {
		ReceiptHash string `json:"receipt_hash"`
		EntryHash   string `json:"entry_hash"`
		Sequence    uint64 `json:"sequence"`
	}
	if json.Unmarshal(trimmed, &probe) != nil {
		return false
	}
	return probe.EntryHash == "" && probe.Sequence == 0
}

func verifyStandaloneReceipt(res *Result, loc string, raw []byte, opts VerifyOptions) {
	rec, err := receipt.DecodeStrict(raw)
	if err != nil {
		res.InvalidEvents++
		status := classifyReceiptDecodeErr(err)
		res.escalate(status, "receipt_decode", loc, 0, 1, err.Error())
		return
	}
	ev := VerifiedEvent{Receipt: rec}
	sigStatus := verifyReceiptTrust(res, &ev, loc, 0, 1, opts)
	res.TotalEvents++
	switch sigStatus {
	case StatusValid:
		res.VerifiedEvents++
	case StatusInvalid, StatusUnsupported:
		res.InvalidEvents++
	default:
		res.UnverifiedEvents++
	}
	res.recordTimestamp(rec.Timestamp)
	res.Events = append(res.Events, ev)
}

type chainState struct {
	seenAny          bool
	startExpectedSeq uint64
	expectedSeq      uint64
	prevEntryHash    string
	prevReceiptHash  string
}

func verifyDirectory(res *Result, dir string, opts VerifyOptions) {
	if opts.StrictPermissions {
		if info, err := os.Lstat(dir); err == nil && secperm.TooPermissive(info.Mode().Perm(), 0o077) {
			res.ChainIntact = false
			res.escalate(StatusInvalid, "unsafe_permissions", dir, 0, 0, fmt.Sprintf("directory mode %04o too permissive", info.Mode().Perm()))
			return
		}
	}

	segDir := filepath.Join(dir, "segments")
	sdInfo, err := os.Lstat(segDir)
	if err != nil {
		res.ChainIntact = false
		if os.IsNotExist(err) {
			res.escalate(StatusIncomplete, "missing_segments_dir", segDir, 0, 0, "segments directory not found")
		} else {
			res.escalate(StatusInvalid, "stat_error", segDir, 0, 0, err.Error())
		}
		return
	}
	if sdInfo.Mode()&os.ModeSymlink != 0 || !sdInfo.IsDir() {
		res.ChainIntact = false
		res.escalate(StatusInvalid, "symlink_rejected", segDir, 0, 0, "segments directory must be a non-symlink directory")
		return
	}
	if opts.StrictPermissions && secperm.TooPermissive(sdInfo.Mode().Perm(), 0o077) {
		res.ChainIntact = false
		res.escalate(StatusInvalid, "unsafe_permissions", segDir, 0, 0, fmt.Sprintf("segments directory mode %04o too permissive", sdInfo.Mode().Perm()))
		return
	}

	// Load manifest.json if present to detect retention pruning vs arbitrary deletion.
	manifestPath := filepath.Join(dir, "manifest.json")
	var manifest flightrecorder.Manifest
	if _, merr := os.Lstat(manifestPath); merr == nil {
		mbytes, rerr := readBoundedForVerify(manifestPath, maxManifestBytes, opts.StrictPermissions)
		if rerr != nil {
			res.ChainIntact = false
			res.escalate(StatusInvalid, "manifest_read", manifestPath, 0, 0, rerr.Error())
			return
		}
		if uerr := jsonscan.DecodeStrict(mbytes, &manifest); uerr != nil || manifest.SchemaVersion != flightrecorder.CurrentEntrySchemaVersion {
			res.ChainIntact = false
			res.escalate(StatusInvalid, "manifest_corrupt", manifestPath, 0, 0, "corrupt or invalid manifest.json")
			return
		}
		if manifest.PrunedThroughSequence > 0 {
			if _, _, perr := signing.ParseFingerprint(manifest.PrunedAnchorEntryHash); perr != nil {
				res.ChainIntact = false
				res.ChainBreaks++
				res.escalate(StatusInvalid, "manifest_corrupt", manifestPath, manifest.PrunedThroughSequence, 0, "manifest pruned_anchor_entry_hash invalid")
				return
			}
			if _, _, perr := signing.ParseFingerprint(manifest.PrunedAnchorReceiptHash); perr != nil {
				res.ChainIntact = false
				res.ChainBreaks++
				res.escalate(StatusInvalid, "manifest_corrupt", manifestPath, manifest.PrunedThroughSequence, 0, "manifest pruned_anchor_receipt_hash invalid")
				return
			}
		}
		res.PrunedThroughSequence = manifest.PrunedThroughSequence
	} else if !os.IsNotExist(merr) {
		res.ChainIntact = false
		res.escalate(StatusInvalid, "manifest_stat", manifestPath, 0, 0, merr.Error())
		return
	}

	dirEntries, err := os.ReadDir(segDir)
	if err != nil {
		res.ChainIntact = false
		res.escalate(StatusInvalid, "read_segments_dir", segDir, 0, 0, err.Error())
		return
	}

	type segFile struct {
		num  int
		name string
		path string
	}
	var segs []segFile
	for _, de := range dirEntries {
		name := de.Name()
		m := segFileRe.FindStringSubmatch(name)
		if m == nil {
			res.ChainIntact = false
			res.escalate(StatusInvalid, "unexpected_file", filepath.Join(segDir, name), 0, 0, fmt.Sprintf("unexpected artifact %q in segments directory", name))
			return
		}
		num, _ := strconv.Atoi(m[1])
		segs = append(segs, segFile{num: num, name: name, path: filepath.Join(segDir, name)})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].num < segs[j].num })

	if len(segs) == 0 {
		res.ChainIntact = false
		res.escalate(StatusIncomplete, "empty_evidence", segDir, 0, 0, "no evidence segments recorded yet")
		return
	}

	state := &chainState{
		startExpectedSeq: 1,
		expectedSeq:      1,
		prevEntryHash:    flightrecorder.GenesisEntryHash,
		prevReceiptHash:  receipt.GenesisReceiptHash,
	}
	if manifest.PrunedThroughSequence > 0 {
		state.startExpectedSeq = manifest.PrunedThroughSequence + 1
		state.expectedSeq = manifest.PrunedThroughSequence + 1
		state.prevEntryHash = manifest.PrunedAnchorEntryHash
		state.prevReceiptHash = manifest.PrunedAnchorReceiptHash
		res.escalate(StatusIncomplete, "retention_pruned_head", manifestPath, manifest.PrunedThroughSequence, 0,
			fmt.Sprintf("history through sequence %d was retention-pruned; genesis continuity starts at pruned anchor %d", manifest.PrunedThroughSequence, state.expectedSeq))
	} else if segs[0].num != 1 {
		res.ChainIntact = false
		res.ChainBreaks++
		res.escalate(StatusInvalid, "missing_genesis_segment", segs[0].path, 0, 0,
			fmt.Sprintf("segment sequence starts at %s without manifest retention anchor", segs[0].name))
	}

	entryIndex := make(map[uint64]flightrecorder.Entry)
	for idx, seg := range segs {
		if idx > 0 && seg.num != segs[idx-1].num+1 {
			res.ChainIntact = false
			res.ChainBreaks++
			res.escalate(StatusInvalid, "missing_segment", seg.path, state.expectedSeq, 0,
				fmt.Sprintf("missing segment between %s and %s", segs[idx-1].name, seg.name))
			break
		}
		raw, rerr := readBoundedForVerify(seg.path, maxVerifyFileBytes, opts.StrictPermissions)
		if rerr != nil {
			res.ChainIntact = false
			res.escalate(StatusInvalid, "unsafe_segment", seg.path, state.expectedSeq, 0, rerr.Error())
			break
		}
		verifySegmentBytes(res, seg.name, raw, state, false, opts)
	}
	for _, ev := range res.Events {
		if ev.Sequence > 0 {
			entryIndex[ev.Sequence] = flightrecorder.Entry{
				Sequence:  ev.Sequence,
				EntryHash: ev.EntryHash,
				Receipt:   ev.Receipt,
			}
		}
	}

	if !state.seenAny && res.Status == StatusValid {
		res.ChainIntact = false
		res.escalate(StatusIncomplete, "empty_evidence", dir, 0, 0, "segments contain zero entries")
	}

	// Verify checkpoints.jsonl if present so checkpoint tampering or signature failure is surfaced.
	cpPath := filepath.Join(dir, "checkpoints.jsonl")
	if _, cerr := os.Lstat(cpPath); cerr == nil {
		verifyCheckpointsFile(res, cpPath, entryIndex, opts)
	} else if !os.IsNotExist(cerr) {
		res.escalate(StatusInvalid, "checkpoint_stat", cpPath, 0, 0, cerr.Error())
	}
}

func verifySegmentBytes(res *Result, segName string, raw []byte, state *chainState, allowArbitraryStart bool, opts VerifyOptions) {
	br := bufio.NewReader(bytes.NewReader(raw))
	lineNum := 0
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			if !strings.HasSuffix(string(line), "\n") {
				res.ChainIntact = false
				res.InvalidEvents++
				res.ChainBreaks++
				res.escalate(StatusInvalid, "truncated_tail", segName, state.expectedSeq, lineNum,
					fmt.Sprintf("truncated trailing entry at %s:%d (missing terminating newline)", segName, lineNum))
				break
			}
			entry, derr := flightrecorder.DecodeEntryStrict(line)
			if derr != nil {
				res.ChainIntact = false
				res.InvalidEvents++
				status := StatusInvalid
				if errors.Is(derr, flightrecorder.ErrUnsupportedEntry) ||
					errors.Is(derr, receipt.ErrUnsupportedSchema) ||
					errors.Is(derr, receipt.ErrUnsupportedAlgorithm) {
					status = StatusUnsupported
				}
				res.escalate(status, "entry_decode", segName, state.expectedSeq, lineNum, derr.Error())
				if errors.Is(err, io.EOF) {
					break
				}
				continue
			}

			if !state.seenAny {
				state.seenAny = true
				res.FirstSequence = entry.Sequence
				if allowArbitraryStart && entry.Sequence > 1 {
					state.expectedSeq = entry.Sequence
					state.prevEntryHash = entry.PrevEntryHash
					state.prevReceiptHash = entry.Receipt.PrevReceiptHash
				}
			}
			res.LastSequence = entry.Sequence
			res.TotalEvents++
			res.recordTimestamp(entry.Timestamp)

			if entry.Sequence != state.expectedSeq {
				res.ChainIntact = false
				res.ChainBreaks++
				kind := "sequence_gap"
				if entry.Sequence < state.expectedSeq {
					kind = "duplicate_or_reordered_sequence"
				}
				res.escalate(StatusInvalid, kind, segName, entry.Sequence, lineNum,
					fmt.Sprintf("expected sequence %d, got %d", state.expectedSeq, entry.Sequence))
			} else {
				if entry.PrevEntryHash != state.prevEntryHash {
					res.ChainIntact = false
					res.ChainBreaks++
					res.escalate(StatusInvalid, "broken_entry_chain", segName, entry.Sequence, lineNum,
						"prev_entry_hash does not match preceding entry_hash")
				}
				if entry.Receipt.PrevReceiptHash != state.prevReceiptHash {
					res.ChainIntact = false
					res.ChainBreaks++
					res.escalate(StatusInvalid, "broken_receipt_chain", segName, entry.Sequence, lineNum,
						"receipt.prev_receipt_hash does not match preceding receipt_hash")
				}
			}

			ev := VerifiedEvent{
				Sequence:  entry.Sequence,
				EntryHash: entry.EntryHash,
				Segment:   segName,
				Receipt:   entry.Receipt,
			}
			sigStatus := verifyReceiptTrust(res, &ev, segName, entry.Sequence, lineNum, opts)
			switch sigStatus {
			case StatusValid:
				res.VerifiedEvents++
			case StatusInvalid, StatusUnsupported:
				res.InvalidEvents++
			default:
				res.UnverifiedEvents++
			}
			res.Events = append(res.Events, ev)

			state.expectedSeq = entry.Sequence + 1
			state.prevEntryHash = entry.EntryHash
			state.prevReceiptHash = entry.Receipt.ReceiptHash
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			res.ChainIntact = false
			res.escalate(StatusInvalid, "segment_read", segName, state.expectedSeq, lineNum, err.Error())
			break
		}
	}
}

func verifyReceiptTrust(res *Result, ev *VerifiedEvent, loc string, seq uint64, line int, opts VerifyOptions) Status {
	r := ev.Receipt
	if r.SigningKeyFingerprint != "" {
		res.SignerFingerprints = appendUnique(res.SignerFingerprints, r.SigningKeyFingerprint)
	}
	if !r.IsSigned() {
		ev.AuthenticityStatus = StatusIncomplete
		ev.CryptographicValid = false
		msg := "receipt is unsigned; structural hash chain cannot prove cryptographic origin"
		if opts.RequireSignature {
			msg = "unsigned receipt violates required signature verification policy"
		}
		res.escalate(StatusIncomplete, "unsigned_receipt", loc, seq, line, msg)
		return StatusIncomplete
	}

	err := receipt.VerifySignature(r, opts.TrustedPublicKeys...)
	if err == nil {
		ev.AuthenticityStatus = StatusValid
		ev.CryptographicValid = true
		return StatusValid
	}
	ev.CryptographicValid = false
	switch {
	case errors.Is(err, receipt.ErrUntrustedKey):
		ev.AuthenticityStatus = StatusUntrusted
		res.escalate(StatusUntrusted, "untrusted_key", loc, seq, line, err.Error())
		return StatusUntrusted
	case errors.Is(err, receipt.ErrUnsupportedSchema), errors.Is(err, receipt.ErrUnsupportedAlgorithm):
		ev.AuthenticityStatus = StatusUnsupported
		res.escalate(StatusUnsupported, "unsupported_receipt", loc, seq, line, err.Error())
		return StatusUnsupported
	default:
		ev.AuthenticityStatus = StatusInvalid
		res.escalate(StatusInvalid, "invalid_signature", loc, seq, line, err.Error())
		return StatusInvalid
	}
}

func verifyCheckpointsFile(res *Result, cpPath string, entries map[uint64]flightrecorder.Entry, opts VerifyOptions) {
	raw, err := readBoundedForVerify(cpPath, maxVerifyFileBytes, opts.StrictPermissions)
	if err != nil {
		res.escalate(StatusInvalid, "checkpoint_read", cpPath, 0, 0, err.Error())
		return
	}
	br := bufio.NewReader(bytes.NewReader(raw))
	lineNum := 0
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			if !strings.HasSuffix(string(line), "\n") {
				res.ChainIntact = false
				res.ChainBreaks++
				res.escalate(StatusInvalid, "checkpoint_truncated", cpPath, 0, lineNum, "truncated checkpoint line")
				return
			}
			var cp flightrecorder.Checkpoint
			if err := jsonscan.DecodeStrict(line, &cp); err != nil {
				res.escalate(StatusInvalid, "checkpoint_malformed", cpPath, 0, lineNum, err.Error())
				return
			}
			if cp.SchemaVersion != flightrecorder.CurrentEntrySchemaVersion {
				res.escalate(StatusUnsupported, "checkpoint_schema", cpPath, cp.Sequence, lineNum, "unsupported checkpoint schema")
				continue
			}
			if cp.Sequence > res.PrunedThroughSequence {
				ent, ok := entries[cp.Sequence]
				if !ok {
					res.ChainIntact = false
					res.ChainBreaks++
					res.escalate(StatusInvalid, "checkpoint_missing_entry", cpPath, cp.Sequence, lineNum, "checkpoint references sequence not found in segments")
				} else if ent.EntryHash != cp.EntryHash || ent.Receipt.ReceiptHash != cp.ReceiptHash {
					res.ChainIntact = false
					res.ChainBreaks++
					res.escalate(StatusInvalid, "checkpoint_mismatch", cpPath, cp.Sequence, lineNum, "checkpoint hashes disagree with chain entries")
				}
			}
			if cp.Signature != "" {
				if cp.SigningAlg != receipt.SigningAlgEd25519 || cp.SigningKeyPurpose != string(signing.PurposeReceiptSigning) {
					res.escalate(StatusInvalid, "checkpoint_key_purpose", cpPath, cp.Sequence, lineNum, "invalid checkpoint signing alg or purpose")
					continue
				}
				if strings.ContainsAny(cp.Signature, "\r\n\t ") {
					res.escalate(StatusInvalid, "checkpoint_sig_invalid", cpPath, cp.Sequence, lineNum, "non-canonical whitespace in checkpoint signature")
					continue
				}
				sigBytes, dErr := base64.StdEncoding.Strict().DecodeString(cp.Signature)
				if dErr != nil || len(sigBytes) != ed25519.SignatureSize {
					res.escalate(StatusInvalid, "checkpoint_sig_invalid", cpPath, cp.Sequence, lineNum, "malformed checkpoint signature")
					continue
				}
				preimage, pErr := cp.CheckpointPreimage()
				if pErr != nil {
					res.escalate(StatusInvalid, "checkpoint_preimage", cpPath, cp.Sequence, lineNum, pErr.Error())
					continue
				}
				var matched ed25519.PublicKey
				for _, pub := range opts.TrustedPublicKeys {
					if signing.VerifyFingerprint(pub, cp.SigningKeyFingerprint) == nil {
						matched = pub
						break
					}
				}
				if matched == nil {
					res.escalate(StatusUntrusted, "checkpoint_untrusted", cpPath, cp.Sequence, lineNum, "checkpoint signed by untrusted key "+cp.SigningKeyFingerprint)
					continue
				}
				if !ed25519.Verify(matched, preimage, sigBytes) {
					res.escalate(StatusInvalid, "checkpoint_sig_invalid", cpPath, cp.Sequence, lineNum, "checkpoint signature mismatch")
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			res.escalate(StatusInvalid, "checkpoint_read", cpPath, 0, lineNum, rerr.Error())
			return
		}
	}
}

func (r *Result) recordTimestamp(ts string) {
	if ts == "" {
		return
	}
	if r.StartTime == "" || ts < r.StartTime {
		r.StartTime = ts
	}
	if r.EndTime == "" || ts > r.EndTime {
		r.EndTime = ts
	}
}

func (r *Result) finalize() {
	r.AuthenticityVerified = r.Status == StatusValid && r.TotalEvents > 0 && r.VerifiedEvents == r.TotalEvents
	if r.ChainChecked && r.ChainBreaks > 0 {
		r.ChainIntact = false
	}
	switch r.Status {
	case StatusValid:
		if r.ChainChecked {
			r.Summary = fmt.Sprintf("VALID: %d/%d events chain-continuous and Ed25519-authenticated", r.VerifiedEvents, r.TotalEvents)
		} else {
			r.Summary = "VALID: receipt digest and Ed25519 signature verified against trusted key"
		}
	case StatusInvalid:
		r.Summary = fmt.Sprintf("INVALID: detected %d anomalies (%d invalid events, %d chain breaks)", len(r.Anomalies), r.InvalidEvents, r.ChainBreaks)
	case StatusUntrusted:
		r.Summary = fmt.Sprintf("UNTRUSTED: signatures cannot be authenticated by configured trusted keys (signers=%s)", strings.Join(r.SignerFingerprints, ","))
	case StatusUnsupported:
		r.Summary = "UNSUPPORTED: evidence contains unrecognized schema version or signing algorithm"
	case StatusIncomplete:
		r.Summary = fmt.Sprintf("INCOMPLETE: %d events parsed (%d verified, %d unsigned/unverified); cryptographic authenticity not established",
			r.TotalEvents, r.VerifiedEvents, r.UnverifiedEvents)
	}
}

func readBoundedForVerify(path string, maxBytes int64, strictPerms bool) ([]byte, error) {
	disallowed := securefile.DisallowGroupOrWorldWrite
	if strictPerms {
		disallowed = securefile.DisallowGroupOrWorldAccess
	}
	return securefile.Read(path, securefile.Options{
		MaxBytes:        maxBytes,
		DisallowedPerms: disallowed,
		RejectSymlink:   true,
	})
}

func classifyReceiptDecodeErr(err error) Status {
	switch {
	case errors.Is(err, receipt.ErrUnsupportedSchema), errors.Is(err, receipt.ErrUnsupportedAlgorithm):
		return StatusUnsupported
	default:
		return StatusInvalid
	}
}

func appendUnique(slice []string, item string) []string {
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}
