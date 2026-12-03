// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// StrictIntegrityError fails closed in strict mode when installed bundle
// integrity checks fail unless rules.allow_degraded is explicitly enabled.
func StrictIntegrityError(cfg *config.Config, result *LoadResult) error {
	if result == nil || cfg == nil || cfg.Mode != config.ModeStrict || cfg.Rules.AllowDegraded {
		return nil
	}
	integrityErrs := result.IntegrityErrors()
	if len(integrityErrs) == 0 {
		return nil
	}
	details := make([]string, 0, len(integrityErrs))
	for _, e := range integrityErrs {
		details = append(details, fmt.Sprintf("%s: %s", e.Name, e.Reason))
	}
	return fmt.Errorf(
		"rule bundle integrity failure in strict mode: %s (verify or reinstall the bundle(s), or set rules.allow_degraded: true only as an emergency override)",
		strings.Join(details, "; "),
	)
}
