// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package killswitch

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

type captureEvidenceRecorder struct {
	mu      sync.Mutex
	records []decision.EvidenceInput
}

func (c *captureEvidenceRecorder) RecordDecision(_ context.Context, ev decision.EvidenceInput) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, ev)
	return nil
}

func TestKillSwitchLogEventMasksSessionIDs(t *testing.T) {
	t.Parallel()

	var auditBuf bytes.Buffer
	auditLog, err := audit.New(audit.Options{
		Stream: &auditBuf,
		Format: "json",
		Level:  "info",
	})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	evRec := &captureEvidenceRecorder{}
	ctrl := New(config.Defaults(), Options{
		Audit:    auditLog,
		Evidence: evRec,
	})

	for _, rawSess := range []string{"short9", "sess_secret_token_abcdefghijklmnopqrstuvwxyz"} {
		if _, err := ctrl.KillSession(rawSess, "secops\nforged", "test reason"); err != nil {
			t.Fatalf("KillSession(%q): %v", rawSess, err)
		}
		if strings.Contains(auditBuf.String(), rawSess) {
			t.Fatalf("raw session ID %q leaked into audit log: %s", rawSess, auditBuf.String())
		}
		evRec.mu.Lock()
		for _, rec := range evRec.records {
			if strings.Contains(rec.Target, rawSess) || strings.Contains(rec.Decision.Summary, rawSess) {
				evRec.mu.Unlock()
				t.Fatalf("raw session ID %q leaked into evidence record: target=%q summary=%q", rawSess, rec.Target, rec.Decision.Summary)
			}
		}
		evRec.mu.Unlock()
	}
}
