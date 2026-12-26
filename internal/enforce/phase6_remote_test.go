// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
)

type stubForwarder struct {
	mu     sync.Mutex
	policy string
	err    error
	calls  int
}

func (s *stubForwarder) SubmitEntry(_ context.Context, _ flightrecorder.Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.err
}

func (s *stubForwarder) Policy() string { return s.policy }

func (s *stubForwarder) Close(context.Context) error { return nil }

func forwarderCalls(f *stubForwarder) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newForwarderTestEngine(t *testing.T, fwd *stubForwarder, mutate func(*Engine)) *Engine {
	t.Helper()
	eng, _, _, _, _ := setupPhase5TestEngine(t, nil)
	eng.Forwarder = fwd
	if mutate != nil {
		mutate(eng)
	}
	return eng
}

func TestBestEffortForwarderFailureDoesNotBlock(t *testing.T) {
	fwd := &stubForwarder{policy: remote.PolicyBestEffort, err: errors.New("remote unavailable")}
	eng := newForwarderTestEngine(t, fwd, nil)

	err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
		EventType: "fetch_allow",
		Category:  "network_egress",
		Operation: "GET",
		Target:    "https://example.com/",
		Outcome:   "allowed",
		Decision:  decision.Allow("fetch", "scanner"),
	})
	if err != nil {
		t.Fatalf("best_effort must not block the operation: %v", err)
	}
	if forwarderCalls(fwd) != 1 {
		t.Fatalf("forwarder was not called: %d", forwarderCalls(fwd))
	}
	status, serr := eng.Recorder.Status()
	if serr != nil {
		t.Fatal(serr)
	}
	if status.HeadSequence != 1 {
		t.Fatalf("local evidence was not recorded despite remote failure: %+v", status)
	}
}

func TestFailClosedForwarderFailureBlocksProtectedOperation(t *testing.T) {
	fwd := &stubForwarder{policy: remote.PolicyFailClosed, err: errors.New("queue full")}
	eng := newForwarderTestEngine(t, fwd, nil)

	err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
		EventType: "fetch_allow",
		Category:  "network_egress",
		Operation: "GET",
		Target:    "https://example.com/",
		Outcome:   "allowed",
		Decision:  decision.Allow("fetch", "scanner"),
	})
	if err == nil {
		t.Fatal("fail_closed must block when remote persistence cannot be met")
	}
	if !strings.Contains(err.Error(), string(blockreason.EvidenceFailure)) {
		t.Fatalf("expected evidence_failure error, got %v", err)
	}
}

func TestFailClosedForwarderFailureAppendsSignedBlockedCorrection(t *testing.T) {
	fwd := &stubForwarder{policy: remote.PolicyFailClosed, err: errors.New("queue full")}
	eng, evDir, pub, _, _ := setupPhase5TestEngine(t, nil)
	eng.Forwarder = fwd

	err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
		EventType: "fetch_allow",
		Category:  "network_egress",
		Operation: "GET",
		Target:    "https://example.com/",
		Outcome:   "allowed",
		Decision:  decision.Allow("fetch", "scanner"),
	})
	if err == nil || !strings.Contains(err.Error(), string(blockreason.EvidenceFailure)) {
		t.Fatalf("expected evidence_failure error, got %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("close engine: %v", err)
	}
	res, verr := evidence.VerifyPath(evDir, evidence.VerifyOptions{
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		RequireSignature:  true,
	})
	if verr != nil {
		t.Fatalf("verify evidence: %v", verr)
	}
	if res.Status != evidence.StatusValid || !res.AuthenticityVerified || res.TotalEvents != 2 {
		t.Fatalf("expected two VALID signed receipts, got status=%s auth=%t total=%d anomalies=%+v", res.Status, res.AuthenticityVerified, res.TotalEvents, res.Anomalies)
	}
	first := res.Events[0].Receipt
	second := res.Events[1].Receipt
	if first.Verdict != decision.VerdictAllow || first.Outcome != receipt.OutcomeAllowed {
		t.Fatalf("first receipt should preserve the original allowed decision: %+v", first)
	}
	if second.Verdict != decision.VerdictBlock || second.Outcome != receipt.OutcomeBlocked || second.ReasonCode != blockreason.EvidenceFailure {
		t.Fatalf("final receipt should record the blocked outcome: %+v", second)
	}
	if second.EvidenceMetadata == nil {
		t.Fatalf("final receipt missing structured evidence metadata")
	}
	if second.EvidenceMetadata.Version != receipt.EvidenceMetadataVersion ||
		second.EvidenceMetadata.Finalization != receipt.FinalizationRemoteDeliveryFailure ||
		second.EvidenceMetadata.SupersedesReceiptID != first.ReceiptID ||
		second.EvidenceMetadata.SupersedesReceiptHash != first.ReceiptHash ||
		second.EvidenceMetadata.DeliveryPolicy != remote.PolicyFailClosed {
		t.Fatalf("unexpected correction metadata: %+v", second.EvidenceMetadata)
	}
	if second.EventID == first.EventID {
		t.Fatalf("correction receipt must be a distinct signed event")
	}
	if second.PrevReceiptHash != first.ReceiptHash {
		t.Fatalf("correction receipt is not chained to superseded receipt")
	}
}

func TestFailClosedDoesNotBlockEmergencyStop(t *testing.T) {
	fwd := &stubForwarder{policy: remote.PolicyFailClosed, err: errors.New("network down")}
	eng := newForwarderTestEngine(t, fwd, nil)

	cases := []decision.Decision{
		decision.KillSwitch("api", "killswitch", "api", "operator stop"),
		decision.Contain("mcp_stdio", "airlock", "hard", "auto containment"),
	}
	for _, d := range cases {
		err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "emergency",
			Category:  "killswitch_lifecycle",
			Operation: "activate",
			Target:    "global",
			Outcome:   "kill_switched",
			Decision:  d,
		})
		if err != nil {
			t.Fatalf("emergency stop was blocked by remote evidence failure: %v", err)
		}
	}
	if forwarderCalls(fwd) != len(cases) {
		t.Fatalf("forwarder calls = %d, want %d", forwarderCalls(fwd), len(cases))
	}
}

func TestForwarderSuccessLeavesOperationAllowed(t *testing.T) {
	fwd := &stubForwarder{policy: remote.PolicyFailClosed}
	eng := newForwarderTestEngine(t, fwd, nil)
	err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
		EventType: "mcp_allow",
		Category:  "mcp_mediation",
		Operation: "tools/call",
		Target:    "read_file",
		Outcome:   "allowed",
		Decision:  decision.Allow("mcp_stdio", "mcp"),
	})
	if err != nil {
		t.Fatalf("successful delivery must not block: %v", err)
	}
}
