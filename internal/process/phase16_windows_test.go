// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package process_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
)

// TestPhase16T14WindowsNetworkDenyFailsClosed documents and tests the Windows
// boundary: Job Objects supervise process trees but cannot enforce network
// denial, so sandbox.network_mode=deny must fail closed with ErrUnsupported.
func TestPhase16T14WindowsNetworkDenyFailsClosed(t *testing.T) {
	caps := process.ProbeCapabilities()
	if caps.NetworkDeny {
		t.Fatalf("windows capabilities must not claim network deny support: %+v", caps)
	}
	if !caps.JobObjects || !caps.ProcessGroupKill {
		t.Fatalf("windows Job Object capabilities missing: %+v", caps)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ws := t.TempDir()
	_, err = process.Start(context.Background(), process.Spec{
		Command:      exe,
		Args:         []string{"-test.run=^$"},
		Dir:          ws,
		GraceTimeout: 100 * time.Millisecond,
		Sandbox: config.Sandbox{
			Enabled:     true,
			NetworkMode: config.SandboxNetworkDeny,
			Workspace:   ws,
		},
	})
	if !errors.Is(err, process.ErrUnsupported) {
		t.Fatalf("windows network_mode=deny Start error=%v, want ErrUnsupported", err)
	}
}
