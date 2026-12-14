// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// RemoteVerifyOptions configures local + remote evidence verification.
type RemoteVerifyOptions struct {
	Verify VerifyOptions
	// RemoteRecords are envelope records retrieved from an independent destination.
	RemoteRecords []sink.Record
	// RemoteAvailable is false when retrieval failed; the result then reports an
	// incomplete comparison instead of pretending the remote store was empty.
	RemoteAvailable bool
	// RequireCheckpoint fails completeness when no remote checkpoint can be
	// validated against a locally signed checkpoint.
	RequireCheckpoint bool
	// RemoteIntegrityFailure reports that retrieval found structurally invalid
	// or tampered records. The result is then INVALID, not merely unavailable.
	RemoteIntegrityFailure bool
}

// RemoteVerifyResult reports integrity, authenticity, and completeness of local
// evidence compared with independently preserved remote records.
type RemoteVerifyResult struct {
	Status          Status `json:"status"`
	LocalStatus     Status `json:"local_status"`
	RemoteStatus    Status `json:"remote_status"`
	Summary         string `json:"summary"`
	EvidencePath    string `json:"evidence_path"`
	RemoteAvailable bool   `json:"remote_available"`

	LocalChainIntact           bool `json:"local_chain_intact"`
	LocalAuthenticityVerified  bool `json:"local_authenticity_verified"`
	RemoteAuthenticityVerified bool `json:"remote_authenticity_verified"`

	RemoteRecordCount       int `json:"remote_record_count"`
	RemoteEntryRecords      int `json:"remote_entry_records"`
	RemoteCheckpointRecords int `json:"remote_checkpoint_records"`
	RemoteVerifiedEvents    int `json:"remote_verified_events"`
	RemoteUnsignedEvents    int `json:"remote_unsigned_events"`
	RemoteInvalidRecords    int `json:"remote_invalid_records"`
	RemoteUntrustedRecords  int `json:"remote_untrusted_records"`

	CheckpointsVerified int `json:"checkpoints_verified"`
	CheckpointsMissing  int `json:"checkpoints_missing"`
	CheckpointsInvalid  int `json:"checkpoints_invalid"`

	MatchedSequences int      `json:"matched_sequences"`
	MissingRemote    []uint64 `json:"missing_remote,omitempty"`
	MissingLocal     []uint64 `json:"missing_local,omitempty"`
	RewriteDetected  bool     `json:"local_rewrite_detected"`
	RollbackDetected bool     `json:"local_rollback_detected"`
	RemoteTampered   bool     `json:"remote_tampering_detected"`

	Anomalies []Anomaly `json:"anomalies,omitempty"`
}

// VerifyRemote verifies the local chain with the Phase 5 verifier, validates
// each remote record independently, and compares the two views.
//
// It never writes, repairs, or moves evidence. A remote record can never turn an
// INVALID local chain into VALID.
func VerifyRemote(localPath string, opts RemoteVerifyOptions) (RemoteVerifyResult, error) {
	local, err := VerifyPath(localPath, opts.Verify)
	if err != nil {
		return RemoteVerifyResult{}, err
	}
	out := RemoteVerifyResult{
		LocalStatus:               local.Status,
		EvidencePath:              local.SourcePath,
		RemoteAvailable:           opts.RemoteAvailable,
		LocalChainIntact:          local.ChainIntact,
		LocalAuthenticityVerified: local.AuthenticityVerified,
		Anomalies:                 append([]Anomaly(nil), local.Anomalies...),
	}
	remoteStatus := StatusValid

	escalate := func(s Status, kind string, seq uint64, msg string) {
		if statusSeverity(s) > statusSeverity(remoteStatus) {
			remoteStatus = s
		}
		out.Anomalies = append(out.Anomalies, Anomaly{Status: s, Kind: kind, Sequence: seq, Message: msg})
	}

	if opts.RemoteIntegrityFailure {
		out.RemoteTampered = true
		escalate(StatusInvalid, "remote_integrity_failure", 0, "remote records failed structural or hash validation")
	}
	if !opts.RemoteAvailable && !opts.RemoteIntegrityFailure {
		escalate(StatusIncomplete, "remote_unavailable", 0, "remote evidence was not retrieved; completeness cannot be established")
	}

	out.RemoteRecordCount = len(opts.RemoteRecords)
	for _, rec := range opts.RemoteRecords {
		if verr := rec.Validate(); verr != nil {
			out.RemoteTampered = true
			out.RemoteInvalidRecords++
			escalate(StatusInvalid, "remote_record_invalid", rec.Sequence, verr.Error())
			continue
		}
		switch rec.Kind {
		case sink.KindEntry:
			out.RemoteEntryRecords++
			entry, derr := flightrecorder.DecodeEntryStrict(rec.Entry)
			if derr != nil {
				out.RemoteTampered = true
				out.RemoteInvalidRecords++
				escalate(StatusInvalid, "remote_entry_invalid", rec.Sequence, derr.Error())
				continue
			}
			if !entry.Receipt.IsSigned() {
				out.RemoteUnsignedEvents++
				escalate(StatusIncomplete, "remote_unsigned", rec.Sequence, "remote entry carries no signature; authenticity is not established")
				continue
			}
			sigErr := receipt.VerifySignature(entry.Receipt, opts.Verify.TrustedPublicKeys...)
			switch {
			case sigErr == nil:
				out.RemoteVerifiedEvents++
			case errors.Is(sigErr, receipt.ErrUntrustedKey):
				out.RemoteUntrustedRecords++
				escalate(StatusUntrusted, "remote_untrusted_key", rec.Sequence, sigErr.Error())
			default:
				out.RemoteInvalidRecords++
				escalate(StatusInvalid, "remote_signature_invalid", rec.Sequence, sigErr.Error())
			}
		case sink.KindCheckpoint:
			out.RemoteCheckpointRecords++
		default:
			out.RemoteInvalidRecords++
			escalate(StatusInvalid, "remote_record_kind", rec.Sequence, "unsupported remote record kind")
		}
	}

	cmp, cerr := CompareRemote(local, opts.RemoteRecords)
	if cerr != nil {
		out.RemoteTampered = true
		escalate(StatusInvalid, "remote_record_invalid", 0, cerr.Error())
	} else {
		out.MatchedSequences = cmp.MatchedSequences
		out.MissingRemote = cmp.MissingRemote
		out.MissingLocal = cmp.UnknownRemote
		out.RewriteDetected = cmp.RewriteDetected
		out.RollbackDetected = cmp.RollbackDetected
		if cmp.RewriteDetected {
			out.RemoteTampered = true
			escalate(StatusInvalid, "local_rewrite", 0, "local entries disagree with remote-preserved entry or receipt hashes")
		}
		if cmp.RollbackDetected {
			escalate(StatusInvalid, "local_rollback", 0, "remote evidence holds sequences beyond the local head; local evidence was truncated or rolled back")
		}
		if len(cmp.MissingRemote) > 0 {
			escalate(StatusIncomplete, "missing_remote", 0,
				fmt.Sprintf("%d local sequence(s) were never preserved remotely", len(cmp.MissingRemote)))
		}
	}

	// Validate remote checkpoints against locally signed checkpoints.
	anchors, cpErr := loadLocalCheckpointAnchors(local.SourcePath, opts.Verify.TrustedPublicKeys)
	if cpErr != nil {
		out.CheckpointsInvalid++
		escalate(StatusInvalid, "checkpoint_unreadable", 0, cpErr.Error())
	}
	for _, rec := range opts.RemoteRecords {
		if rec.Kind != sink.KindCheckpoint {
			continue
		}
		anchor, ok := anchors[rec.Sequence]
		if !ok {
			out.CheckpointsMissing++
			escalate(StatusIncomplete, "checkpoint_missing", rec.Sequence, "no locally signed checkpoint matches this remote checkpoint")
			continue
		}
		if anchor.entryHash != rec.EntryHash || anchor.receiptHash != rec.ReceiptHash {
			out.CheckpointsInvalid++
			escalate(StatusInvalid, "checkpoint_mismatch", rec.Sequence, "remote checkpoint hashes disagree with the locally signed checkpoint")
			continue
		}
		if !anchor.verified {
			out.CheckpointsMissing++
			escalate(StatusIncomplete, "checkpoint_unsigned", rec.Sequence, "local checkpoint signature could not be verified with a trusted key")
			continue
		}
		out.CheckpointsVerified++
	}
	if opts.RequireCheckpoint && out.CheckpointsVerified == 0 {
		escalate(StatusIncomplete, "checkpoint_required", 0, "no verified remote checkpoint is available")
	}

	// Empty remote evidence is incomplete, never valid.
	if opts.RemoteAvailable && out.RemoteRecordCount == 0 {
		escalate(StatusIncomplete, "empty_remote", 0, "remote destination holds no evidence records")
	}

	out.RemoteStatus = remoteStatus
	out.RemoteAuthenticityVerified = out.RemoteEntryRecords > 0 &&
		out.RemoteVerifiedEvents == out.RemoteEntryRecords &&
		out.RemoteInvalidRecords == 0 && out.RemoteUnsignedEvents == 0 &&
		remoteStatus == StatusValid

	overall := local.Status
	if statusSeverity(remoteStatus) > statusSeverity(overall) {
		overall = remoteStatus
	}
	out.Status = overall
	out.Summary = buildRemoteSummary(out)
	return out, nil
}

func buildRemoteSummary(out RemoteVerifyResult) string {
	var parts []string
	parts = append(parts, "local="+string(out.LocalStatus), "remote="+string(out.RemoteStatus))
	parts = append(parts, fmt.Sprintf("matched=%d", out.MatchedSequences))
	if len(out.MissingRemote) > 0 {
		parts = append(parts, fmt.Sprintf("missing_remote=%d", len(out.MissingRemote)))
	}
	if len(out.MissingLocal) > 0 {
		parts = append(parts, fmt.Sprintf("missing_local=%d", len(out.MissingLocal)))
	}
	if out.RewriteDetected {
		parts = append(parts, "local_rewrite")
	}
	if out.RollbackDetected {
		parts = append(parts, "local_rollback")
	}
	if out.RemoteTampered {
		parts = append(parts, "remote_tampering")
	}
	if out.RemoteCheckpointRecords > 0 || out.CheckpointsVerified > 0 {
		parts = append(parts, fmt.Sprintf("checkpoints_verified=%d", out.CheckpointsVerified))
	}
	return string(out.Status) + ": " + strings.Join(parts, " ")
}

type checkpointAnchor struct {
	entryHash   string
	receiptHash string
	verified    bool
}

// loadLocalCheckpointAnchors reads and verifies checkpoints.jsonl without
// writing anything. A missing checkpoint file is not an error.
func loadLocalCheckpointAnchors(localPath string, trusted []ed25519.PublicKey) (map[uint64]checkpointAnchor, error) {
	out := map[uint64]checkpointAnchor{}
	info, err := os.Lstat(localPath)
	if err != nil {
		return out, err
	}
	if !info.IsDir() {
		return out, nil
	}
	path := filepath.Join(localPath, "checkpoints.jsonl")
	if _, serr := os.Lstat(path); serr != nil {
		if os.IsNotExist(serr) {
			return out, nil
		}
		return out, serr
	}
	raw, rerr := readBoundedForVerify(path, maxVerifyFileBytes, false)
	if rerr != nil {
		return out, rerr
	}
	br := bufio.NewReader(bytes.NewReader(raw))
	lineNum := 0
	for {
		line, lerr := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			if !strings.HasSuffix(string(line), "\n") {
				return out, fmt.Errorf("checkpoints.jsonl line %d is truncated", lineNum)
			}
			var cp flightrecorder.Checkpoint
			if derr := jsonscan.DecodeStrict(line, &cp); derr != nil {
				return out, fmt.Errorf("checkpoints.jsonl line %d: %v", lineNum, derr)
			}
			if cp.Sequence == 0 {
				return out, fmt.Errorf("checkpoints.jsonl line %d: missing sequence", lineNum)
			}
			verified := verifyCheckpointSignature(cp, trusted)
			out[cp.Sequence] = checkpointAnchor{
				entryHash:   cp.EntryHash,
				receiptHash: cp.ReceiptHash,
				verified:    verified,
			}
		}
		if lerr != nil {
			if errors.Is(lerr, io.EOF) {
				break
			}
			return out, lerr
		}
	}
	return out, nil
}

func verifyCheckpointSignature(cp flightrecorder.Checkpoint, trusted []ed25519.PublicKey) bool {
	if cp.Signature == "" {
		return false
	}
	if cp.SigningAlg != receipt.SigningAlgEd25519 || cp.SigningKeyPurpose != string(signing.PurposeReceiptSigning) {
		return false
	}
	if strings.ContainsAny(cp.Signature, "\r\n\t ") {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	preimage, perr := cp.CheckpointPreimage()
	if perr != nil {
		return false
	}
	for _, pub := range trusted {
		if signing.VerifyFingerprint(pub, cp.SigningKeyFingerprint) != nil {
			continue
		}
		return ed25519.Verify(pub, preimage, sig)
	}
	return false
}
