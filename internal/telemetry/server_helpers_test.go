// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

func decisionBlock() decision.Decision {
	return decision.Block("fetch", "scanner", blockreason.SSRFMetadata, "metadata destination blocked")
}

func decisionArbitraryTransport() decision.Decision {
	return decision.Allow("https://evil.example/session/abc", "scanner")
}
