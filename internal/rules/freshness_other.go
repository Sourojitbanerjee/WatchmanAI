// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package rules

// WithFreshnessLock executes fn directly on platforms without Unix flock support.
func WithFreshnessLock(_ string, fn func() error) error {
	return fn()
}
