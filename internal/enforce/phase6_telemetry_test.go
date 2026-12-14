// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"context"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/telemetry"
)

func TestEngineDecisionFeedsTelemetry(t *testing.T) {
	eng, _, _, _, _ := setupPhase5TestEngine(t, nil)
	reg := telemetry.NewRegistry()
	tel, err := telemetry.New(telemetry.Options{Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	eng.Telemetry = tel

	if _, err := eng.Apply(context.Background(), decision.Block("fetch", "scanner", blockreason.SSRFMetadata, "metadata blocked")); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
		EventType: "fetch_block",
		Category:  "network_egress",
		Operation: "GET",
		Target:    "https://169.254.169.254/latest/meta-data/",
		Outcome:   "blocked",
		Decision:  decision.Block("fetch", "scanner", blockreason.SSRFMetadata, "metadata blocked"),
	}); err != nil {
		t.Fatalf("RecordDecision: %v", err)
	}

	out := reg.Render()
	for _, want := range []string{
		`watchman_decisions_total{verdict="BLOCK",transport="fetch"} 1`,
		`watchman_blocks_total{transport="fetch"} 1`,
		`watchman_evidence_records_total{verdict="BLOCK"} 1`,
		`# TYPE watchman_active_sessions gauge`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metric missing %q:\n%s", want, out)
		}
	}
}

func TestEngineTelemetryFailureNeverBlocksEmergency(t *testing.T) {
	eng, _, _, _, _ := setupPhase5TestEngine(t, nil)
	// A nil telemetry field is the disabled state; enforcement must be intact.
	eng.Telemetry = nil
	out, err := eng.Apply(context.Background(), decision.KillSwitch("api", "killswitch", "operator", "drill"))
	if err != nil {
		t.Fatalf("KILL_SWITCH must not depend on telemetry: %v", err)
	}
	if out.Verdict != decision.VerdictKillSwitch {
		t.Fatalf("kill switch verdict was altered: %s", out.Verdict)
	}
}
