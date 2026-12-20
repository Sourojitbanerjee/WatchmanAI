// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRateLimiterDomains   = 4096
	maxRateEntriesPerDomain = 4096
)

// RateLimiter enforces per-domain sliding-window request rate limits.
type RateLimiter struct {
	mu           sync.Mutex
	maxPerMinute int
	requests     map[string][]time.Time
	lastCleanup  time.Time
	closed       bool
	nowFn        func() time.Time
}

// RateReservation is a single-use proof of an already debited rate slot from ScanConnect.
type RateReservation struct {
	owner     *RateLimiter
	domain    string
	timestamp time.Time
	consumed  atomic.Bool
}

// NewRateLimiter constructs a sliding-window per-domain RateLimiter.
func NewRateLimiter(maxPerMinute int) *RateLimiter {
	return &RateLimiter{
		maxPerMinute: maxPerMinute,
		requests:     make(map[string][]time.Time),
		lastCleanup:  time.Now(),
		nowFn:        time.Now,
	}
}

func (rl *RateLimiter) currentTime() time.Time {
	if rl != nil && rl.nowFn != nil {
		return rl.nowFn()
	}
	return time.Now()
}

// IsAllowed checks whether domain currently has capacity without consuming a slot.
func (rl *RateLimiter) IsAllowed(domain string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.currentTime()
	rl.maybeCleanupLocked(now)
	cutoff := now.Add(-time.Minute)
	valid := pruneTimestamps(rl.requests[domain], cutoff)
	if len(valid) == 0 {
		delete(rl.requests, domain)
		return 0 < rl.maxPerMinute
	}
	rl.requests[domain] = valid
	return len(valid) < rl.maxPerMinute
}

// Record consumes one rate slot for domain unconditionally.
func (rl *RateLimiter) Record(domain string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.currentTime()
	rl.maybeCleanupLocked(now)
	rl.ensureDomainCapacityLocked(domain, now)
	cur := rl.requests[domain]
	if len(cur) >= maxRateEntriesPerDomain {
		cur = cur[len(cur)-maxRateEntriesPerDomain+1:]
	}
	rl.requests[domain] = append(cur, now)
}

// CheckAndRecord atomically verifies capacity and consumes a slot if allowed.
func (rl *RateLimiter) CheckAndRecord(domain string) bool {
	ok, _ := rl.checkAndRecord(domain, nil, false)
	return ok
}

func (rl *RateLimiter) checkAndRecord(domain string, reservation *RateReservation, mint bool) (bool, *RateReservation) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.currentTime()
	rl.maybeCleanupLocked(now)
	cutoff := now.Add(-time.Minute)
	valid := pruneTimestamps(rl.requests[domain], cutoff)
	rl.requests[domain] = valid

	if reservation != nil && !rl.closed && reservation.owner == rl && reservation.domain == domain && reservation.timestamp.After(cutoff) {
		for _, ts := range valid {
			if ts.Equal(reservation.timestamp) && reservation.consumed.CompareAndSwap(false, true) {
				return true, nil
			}
		}
	}
	if len(valid) >= rl.maxPerMinute {
		return false, nil
	}
	rl.ensureDomainCapacityLocked(domain, now)
	if len(valid) >= maxRateEntriesPerDomain {
		valid = valid[len(valid)-maxRateEntriesPerDomain+1:]
	}
	rl.requests[domain] = append(valid, now)
	if mint && !rl.closed {
		return true, &RateReservation{owner: rl, domain: domain, timestamp: now}
	}
	return true, nil
}

// Close retires issued reservations for this limiter generation.
func (rl *RateLimiter) Close() {
	rl.mu.Lock()
	rl.closed = true
	rl.mu.Unlock()
}

func pruneTimestamps(timestamps []time.Time, cutoff time.Time) []time.Time {
	valid := timestamps[:0]
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}
	return valid
}

func (rl *RateLimiter) maybeCleanupLocked(now time.Time) {
	if now.Sub(rl.lastCleanup) < time.Minute {
		return
	}
	cutoff := now.Add(-time.Minute)
	for domain, timestamps := range rl.requests {
		valid := pruneTimestamps(timestamps, cutoff)
		if len(valid) == 0 {
			delete(rl.requests, domain)
		} else {
			rl.requests[domain] = valid
		}
	}
	rl.lastCleanup = now
}

func (rl *RateLimiter) ensureDomainCapacityLocked(domain string, now time.Time) {
	if _, exists := rl.requests[domain]; exists || len(rl.requests) < maxRateLimiterDomains {
		return
	}
	cutoff := now.Add(-time.Minute)
	for d, timestamps := range rl.requests {
		valid := pruneTimestamps(timestamps, cutoff)
		if len(valid) == 0 {
			delete(rl.requests, d)
		} else {
			rl.requests[d] = valid
		}
	}
	for d := range rl.requests {
		if len(rl.requests) < maxRateLimiterDomains {
			break
		}
		delete(rl.requests, d)
	}
}
