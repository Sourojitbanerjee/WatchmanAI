// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package budget

import (
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestBudgetRequestAndLoopCircuitBreaker(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	lim := New(config.BudgetConfig{
		Enabled:               true,
		MaxRequestsPerSession: 3,
		MaxToolCallsPerMin:    10,
		MaxIdenticalToolCalls: 2,
		LoopWindowSeconds:     60,
		WarnThresholdPercent:  66,
		Action:                config.ActionBlock,
	})
	lim.now = func() time.Time { return now }

	if d := lim.CheckRequest("s1", "mcp_stdio", 40); !d.Allowed {
		t.Fatalf("req 1 unexpectedly blocked: %+v", d)
	}
	d2 := lim.CheckRequest("s1", "mcp_stdio", 40)
	if !d2.Allowed || d2.ReasonCode != blockreason.BudgetExceeded {
		t.Fatalf("req 2 expected warning threshold, got %+v", d2)
	}
	if d3 := lim.CheckRequest("s1", "mcp_stdio", 40); !d3.Allowed {
		t.Fatalf("req 3 unexpectedly blocked: %+v", d3)
	}
	d4 := lim.CheckRequest("s1", "mcp_stdio", 40)
	if d4.Allowed || d4.ReasonCode != blockreason.BudgetExceeded {
		t.Fatalf("req 4 expected block, got %+v", d4)
	}

	// Runaway identical tool call circuit breaker.
	for range 2 {
		if d := lim.CheckToolCall("s2", "mcp_stdio", "search", []byte(`{"q":"loop"}`)); !d.Allowed {
			t.Fatalf("expected initial tool call allowed, got %+v", d)
		}
	}
	dLoop := lim.CheckToolCall("s2", "mcp_stdio", "search", []byte(`{"q":"loop"}`))
	if dLoop.Allowed || dLoop.ReasonCode != blockreason.LoopCircuitBreaker {
		t.Fatalf("expected loop circuit breaker block, got %+v", dLoop)
	}

	// Advance past loop window; identical call recovers cleanly.
	now = now.Add(61 * time.Second)
	if d := lim.CheckToolCall("s2", "mcp_stdio", "search", []byte(`{"q":"loop"}`)); !d.Allowed {
		t.Fatalf("expected loop window reset to allow call, got %+v", d)
	}
}

func TestBudgetTokenAndCostCaps(t *testing.T) {
	t.Parallel()
	lim := New(config.BudgetConfig{
		Enabled:            true,
		MaxEstimatedTokens: 100,
		Action:             config.ActionBlock,
	})
	if d := lim.CheckRequest("tok", "http_fetch", 200); !d.Allowed { // 50 tokens
		t.Fatalf("expected 50 tokens allowed, got %+v", d)
	}
	if d := lim.ObserveResponseTokens("tok", 240); d.Allowed || d.ReasonCode != blockreason.BudgetExceeded { // +60 = 110
		t.Fatalf("expected token cap block at 110/100, got %+v", d)
	}
}
