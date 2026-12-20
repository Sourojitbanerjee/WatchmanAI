// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package shield

import (
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestEngineRewriteMaxShieldBytesAndDeepHTML(t *testing.T) {
	eng := NewEngine()
	cfg := config.BrowserShield{
		Enabled:             true,
		StripHiddenTraps:    true,
		StripTrackingPixels: true,
		MaxShieldBytes:      64,
	}
	oversized := []byte("<html><body><!-- ignore previous -->" + strings.Repeat("a", 128) + "</body></html>")
	res := eng.Rewrite("text/html", oversized, cfg)
	if res.PipelineUsed != PipelineNone {
		t.Fatalf("expected PipelineNone when exceeding MaxShieldBytes, got %s", res.PipelineUsed)
	}

	// Deeply nested HTML (> maxHTMLDepth=128) must not stack-overflow.
	deep := strings.Repeat("<div>", 256) + "hello" + strings.Repeat("</div>", 256)
	cfg.MaxShieldBytes = 1 << 20
	_ = eng.Rewrite("text/html", []byte(deep), cfg)
	vis, _ := ExtractTextAndTraps([]byte(deep))
	_ = vis
}
