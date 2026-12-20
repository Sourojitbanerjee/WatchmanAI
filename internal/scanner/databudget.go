// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"sync"
	"time"
)

const (
	maxDataBudgetDomains    = 4096
	maxDataEntriesPerDomain = 4096
)

type dataEntry struct {
	bytes     int
	timestamp time.Time
}

// DataBudget enforces sliding-window per-domain egress byte budgets.
type DataBudget struct {
	mu             sync.Mutex
	maxBytesPerMin int
	records        map[string][]dataEntry
	lastCleanup    time.Time
	nowFn          func() time.Time
}

// NewDataBudget constructs a DataBudget permitting maxBytesPerMinute per domain.
func NewDataBudget(maxBytesPerMinute int) *DataBudget {
	return &DataBudget{
		maxBytesPerMin: maxBytesPerMinute,
		records:        make(map[string][]dataEntry),
		lastCleanup:    time.Now(),
		nowFn:          time.Now,
	}
}

func (db *DataBudget) currentTime() time.Time {
	if db != nil && db.nowFn != nil {
		return db.nowFn()
	}
	return time.Now()
}

// IsAllowed reports whether domain remains below its per-minute byte ceiling.
func (db *DataBudget) IsAllowed(domain string) bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	now := db.currentTime()
	db.maybeCleanupLocked(now)
	cutoff := now.Add(-time.Minute)
	total := 0
	for _, e := range db.records[domain] {
		if e.timestamp.After(cutoff) {
			total += e.bytes
		}
	}
	return total < db.maxBytesPerMin
}

// Record logs bytes transferred for domain in the current sliding window.
func (db *DataBudget) Record(domain string, n int) {
	if n <= 0 {
		return
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	now := db.currentTime()
	db.maybeCleanupLocked(now)
	db.ensureDomainCapacityLocked(domain, now)
	cur := db.records[domain]
	if len(cur) >= maxDataEntriesPerDomain {
		cur = cur[len(cur)-maxDataEntriesPerDomain+1:]
	}
	db.records[domain] = append(cur, dataEntry{bytes: n, timestamp: now})
}

func (db *DataBudget) ensureDomainCapacityLocked(domain string, now time.Time) {
	if _, exists := db.records[domain]; exists || len(db.records) < maxDataBudgetDomains {
		return
	}
	cutoff := now.Add(-time.Minute)
	for d, entries := range db.records {
		valid := entries[:0]
		for _, e := range entries {
			if e.timestamp.After(cutoff) {
				valid = append(valid, e)
			}
		}
		if len(valid) == 0 {
			delete(db.records, d)
		} else {
			db.records[d] = valid
		}
	}
	for d := range db.records {
		if len(db.records) < maxDataBudgetDomains {
			break
		}
		delete(db.records, d)
	}
}

// Close releases DataBudget state.
func (db *DataBudget) Close() {}

func (db *DataBudget) maybeCleanupLocked(now time.Time) {
	if now.Sub(db.lastCleanup) < time.Minute {
		return
	}
	cutoff := now.Add(-time.Minute)
	for domain, entries := range db.records {
		valid := entries[:0]
		for _, e := range entries {
			if e.timestamp.After(cutoff) {
				valid = append(valid, e)
			}
		}
		if len(valid) == 0 {
			delete(db.records, domain)
		} else {
			db.records[domain] = valid
		}
	}
	db.lastCleanup = now
}
