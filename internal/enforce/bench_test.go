// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce_test

import (
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/containment"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
)

func BenchmarkEnforceApplyAllow(b *testing.B) {
	cfg := config.Defaults()
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		b.Fatal(err)
	}
	ctx := decision.WithActionContext(b.Context(), decision.ActionContext{
		SessionID:  "bench-sess",
		AgentID:    "bench-agent",
		Transport:  "mcp_stdio",
		Action:     "tools/call",
		Target:     "echo",
		ArgsDigest: approval.CanonicalPayloadDigest([]byte(`{"text":"hello"}`)),
	})
	d := decision.Allow("mcp_stdio", "mcp_input")
	b.ReportAllocs()
	for b.Loop() {
		out, err := eng.Apply(ctx, d)
		if err != nil || !out.Allowed {
			b.Fatalf("unexpected deny: %+v err=%v", out, err)
		}
	}
}

func BenchmarkEnforceApplyContained(b *testing.B) {
	cfg := config.Defaults()
	cfg.Containment.Enabled = true
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := eng.Containment.ContainSession("bench-sess", containment.TierHard, "bench", "cap", time.Hour); err != nil {
		b.Fatal(err)
	}
	ctx := decision.WithActionContext(b.Context(), decision.ActionContext{
		SessionID: "bench-sess",
		AgentID:   "bench-agent",
		Transport: "fetch",
		Action:    "GET",
		Target:    "https://example.com",
	})
	d := decision.Allow("fetch", "url")
	b.ReportAllocs()
	for b.Loop() {
		out, err := eng.Apply(ctx, d)
		if err != nil || out.Verdict != decision.VerdictContain {
			b.Fatalf("unexpected result: %+v err=%v", out, err)
		}
	}
}
