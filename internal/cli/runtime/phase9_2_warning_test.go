// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPhase92OptionalMCPControlWarning(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)
	warnOptionalMCPControls(cmd, cfg)
	for _, want := range []string{"mcp_tool_policy", "mcp_session_binding", "tool_chain_detection"} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("expected warning to mention %q, got %q", want, stderr.String())
		}
	}

	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPSessionBinding.Enabled = true
	cfg.ToolChainDetection.Enabled = true
	stderr.Reset()
	warnOptionalMCPControls(cmd, cfg)
	if strings.Contains(stderr.String(), "optional MCP controls disabled") {
		t.Fatalf("unexpected warning when all optional controls are enabled: %q", stderr.String())
	}
}
