// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package chains

import (
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestToolChainDetectionPerSessionIsolation(t *testing.T) {
	t.Parallel()

	m := New(config.ToolChainDetection{
		Enabled: true,
		Action:  config.ActionBlock,
		MaxGap:  1,
	})

	// Session A runs read -> bash exec (hits read-then-exec).
	if v1 := m.CheckAndRecord("sess-A", "read_file", `{"path":"/etc/hosts"}`); v1.Matched {
		t.Fatalf("unexpected chain hit on first step: %+v", v1)
	}
	// Interleaved unrelated step in Session B must NOT trigger Session B or reset Session A.
	if vb := m.CheckAndRecord("sess-B", "bash", `{"command":"echo ok"}`); vb.Matched {
		t.Fatalf("sess-B should be isolated from sess-A history: %+v", vb)
	}

	v2 := m.CheckAndRecord("sess-A", "bash", `{"command":"whoami"}`)
	if !v2.Matched || v2.PatternName != "read-then-exec" || v2.Action != config.ActionBlock {
		t.Fatalf("expected read-then-exec trigger for sess-A, got %+v", v2)
	}
}
