// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
)

func validateBudgetConfig(b BudgetConfig) error {
	if !b.Enabled {
		return nil
	}
	if b.MaxRequestsPerSession < 0 || b.MaxToolCallsPerMin < 0 || b.MaxEstimatedTokens < 0 {
		return fmt.Errorf("budget numeric limits must not be negative")
	}
	if b.MaxCostUSD < 0 {
		return fmt.Errorf("budget.max_cost_usd must not be negative")
	}
	if b.WarnThresholdPercent < 0 || b.WarnThresholdPercent > 100 {
		return fmt.Errorf("budget.warn_threshold_percent (%d) must be in 0..100", b.WarnThresholdPercent)
	}
	if b.MaxIdenticalToolCalls < 0 {
		return fmt.Errorf("budget.max_identical_tool_calls must not be negative")
	}
	if b.LoopWindowSeconds < 0 || b.LoopWindowSeconds > 3600 {
		return fmt.Errorf("budget.loop_window_seconds (%d) must be in 0..3600", b.LoopWindowSeconds)
	}
	if b.Action != "" && !isAllowedAction(b.Action, ActionBlock, ActionWarn) {
		return fmt.Errorf("budget.action %q must be block or warn", b.Action)
	}
	return nil
}

func validateContractConfig(c ContractConfig) error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.Path) == "" {
		return fmt.Errorf("contract.path is required when contract.enabled is true")
	}
	if c.Action != "" && !isAllowedAction(c.Action, ActionBlock, ActionWarn) {
		return fmt.Errorf("contract.action %q must be block or warn", c.Action)
	}
	return nil
}

func validateMediationEnvelopeConfig(m MediationEnvelopeConfig) error {
	if !m.Enabled {
		return nil
	}
	if m.Sign && strings.TrimSpace(m.SigningKeyPath) == "" {
		return fmt.Errorf("mediation_envelope.signing_key_path is required when mediation_envelope.sign is true")
	}
	return nil
}
