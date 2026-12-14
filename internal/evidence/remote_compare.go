// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"fmt"
	"sort"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
)

// RemoteComparison reports the relationship between locally verified evidence
// and the records an independent remote destination preserved.
type RemoteComparison struct {
	LocalRecords     int      `json:"local_records"`
	RemoteRecords    int      `json:"remote_records"`
	MatchedSequences int      `json:"matched_sequences"`
	HeadMatch        bool     `json:"head_match"`
	RollbackDetected bool     `json:"rollback_detected"`
	RewriteDetected  bool     `json:"rewrite_detected"`
	MissingRemote    []uint64 `json:"missing_remote,omitempty"`
	UnknownRemote    []uint64 `json:"unknown_remote,omitempty"`
}

// CompareRemote detects local evidence rewriting or rollback by comparing the
// locally verified chain against remote-preserved entry and checkpoint records.
//
// Rules:
//   - A remote record at a sequence beyond the local head proves local rollback
//     or truncation after the evidence was forwarded.
//   - The same sequence with different entry_hash or receipt_hash proves local
//     rewriting.
//   - A local sequence the remote never preserved proves a failed or tampered
//     forward, reported as MissingRemote.
//
// The comparison is advisory: it never upgrades a local verification failure.
func CompareRemote(local Result, remote []sink.Record) (RemoteComparison, error) {
	cmp := RemoteComparison{LocalRecords: len(local.Events), RemoteRecords: len(remote)}

	type anchor struct {
		entryHash   string
		receiptHash string
	}
	localBySeq := make(map[uint64]anchor, len(local.Events))
	head := uint64(0)
	for _, ev := range local.Events {
		if ev.Sequence == 0 {
			continue
		}
		localBySeq[ev.Sequence] = anchor{entryHash: ev.EntryHash, receiptHash: ev.Receipt.ReceiptHash}
		if ev.Sequence > head {
			head = ev.Sequence
		}
	}

	seenRemote := make(map[uint64]struct{}, len(remote))
	for _, rec := range remote {
		if err := rec.Validate(); err != nil {
			return cmp, fmt.Errorf("remote evidence record is invalid: %w", err)
		}
		if rec.Kind != sink.KindEntry && rec.Kind != sink.KindCheckpoint {
			return cmp, fmt.Errorf("remote evidence record has unsupported kind %q", rec.Kind)
		}
		// Checkpoint anchors are validated against locally signed checkpoints by
		// the caller; they are not chain entries and must never drive entry-level
		// rewrite or rollback classification.
		if rec.Kind != sink.KindEntry {
			continue
		}
		seenRemote[rec.Sequence] = struct{}{}
		if rec.Sequence > head {
			cmp.RollbackDetected = true
			cmp.UnknownRemote = append(cmp.UnknownRemote, rec.Sequence)
			continue
		}
		la, ok := localBySeq[rec.Sequence]
		if !ok {
			continue
		}
		if la.entryHash != rec.EntryHash || la.receiptHash != rec.ReceiptHash {
			cmp.RewriteDetected = true
			continue
		}
		cmp.MatchedSequences++
	}

	for seq := range localBySeq {
		if _, ok := seenRemote[seq]; !ok {
			cmp.MissingRemote = append(cmp.MissingRemote, seq)
		}
	}
	sort.Slice(cmp.MissingRemote, func(i, j int) bool { return cmp.MissingRemote[i] < cmp.MissingRemote[j] })
	sort.Slice(cmp.UnknownRemote, func(i, j int) bool { return cmp.UnknownRemote[i] < cmp.UnknownRemote[j] })

	if head > 0 {
		if _, ok := seenRemote[head]; ok && !cmp.RewriteDetected && len(cmp.UnknownRemote) == 0 {
			cmp.HeadMatch = true
		}
	}
	return cmp, nil
}

// RemoteVerificationStatus derives an overall status for a local/remote comparison.
// Local verification status always dominates: a remote comparison can never turn
// an INVALID local result into VALID.
func RemoteVerificationStatus(local Result, cmp RemoteComparison) Status {
	if local.Status == StatusInvalid {
		return StatusInvalid
	}
	if cmp.RollbackDetected || cmp.RewriteDetected {
		return StatusInvalid
	}
	if len(cmp.MissingRemote) > 0 {
		if local.Status == StatusValid {
			return StatusIncomplete
		}
		return local.Status
	}
	return local.Status
}
