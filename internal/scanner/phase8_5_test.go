// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRateLimiterAndDataBudgetBoundedUnderDomainFlood(t *testing.T) {
	rl := NewRateLimiter(10)
	db := NewDataBudget(1024)
	for i := 0; i < 6000; i++ {
		d := fmt.Sprintf("flood-%d.example.com", i)
		rl.Record(d)
		db.Record(d, 10)
	}
	rl.mu.Lock()
	rlCount := len(rl.requests)
	rl.mu.Unlock()
	if rlCount > maxRateLimiterDomains {
		t.Fatalf("RateLimiter domains exceeded cap: %d > %d", rlCount, maxRateLimiterDomains)
	}

	db.mu.Lock()
	dbCount := len(db.records)
	db.mu.Unlock()
	if dbCount > maxDataBudgetDomains {
		t.Fatalf("DataBudget domains exceeded cap: %d > %d", dbCount, maxDataBudgetDomains)
	}
}

func TestExtractJSONStringValuesDepthBounded(t *testing.T) {
	// 250 levels of nesting exceeds maxJSONWalkDepth (128) and must truncate safely.
	deep := strings.Repeat(`{"a":`, 250) + `"secret"` + strings.Repeat(`}`, 250)
	vals, truncated := extractJSONStringValues(deep, 100)
	if !truncated {
		t.Fatalf("expected truncation on 250-level nested JSON, got vals=%v", vals)
	}
}

func TestScannerLookupHostRespectsTimeoutUnderSemaphore(t *testing.T) {
	s := &Scanner{
		dnsTimeout: 30 * time.Millisecond,
		dnsSem:     make(chan struct{}, 1),
	}
	// Saturate the single DNS semaphore slot.
	s.dnsSem <- struct{}{}
	defer func() { <-s.dnsSem }()

	start := time.Now()
	_, err := s.LookupHost(t.Context(), "example.com")
	if err == nil {
		t.Fatal("expected timeout error when DNS semaphore is saturated")
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Fatalf("LookupHost blocked too long on saturated semaphore: %v", time.Since(start))
	}
}
