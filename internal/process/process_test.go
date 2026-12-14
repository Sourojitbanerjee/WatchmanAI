// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package process_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
)

func TestCapabilitiesAndWorkspaceAndEnvSanitization(t *testing.T) {
	t.Parallel()

	caps := process.ProbeCapabilities()
	if caps.OS != runtime.GOOS || caps.Summary() == "" {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	if err := process.ValidateWorkspace(""); err == nil {
		t.Fatal("empty workspace must fail")
	}
	if err := process.ValidateWorkspace("/etc"); err == nil {
		t.Fatal("/etc workspace must fail")
	}
	if err := process.ValidateWorkspace("/tmp"); err == nil {
		t.Fatal("/tmp workspace must fail")
	}
	safeWS := t.TempDir()
	if err := process.ValidateWorkspace(safeWS); err != nil {
		t.Fatalf("safe TempDir workspace failed: %v", err)
	}

	env := process.SanitizeEnv(
		[]string{"PATH=/usr/bin", "LD_PRELOAD=/tmp/evil.so", "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib", "NODE_OPTIONS=--require=/tmp/bad.js"},
		[]string{"SAFE_VAR=ok"},
	)
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "LD_PRELOAD") || strings.Contains(joined, "DYLD_INSERT_LIBRARIES") || strings.Contains(joined, "NODE_OPTIONS") {
		t.Fatalf("dangerous env vars were not stripped: %v", env)
	}
	if !strings.Contains(joined, "SAFE_VAR=ok") || !strings.Contains(joined, "PATH=/usr/bin") {
		t.Fatalf("safe env vars missing: %v", env)
	}
}

func TestSupervisedCancellationAndKillSwitchTreeCleanup(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("POSIX sleep subprocess test")
	}

	conns := killswitch.NewConnRegistry()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var stdout, stderr bytes.Buffer
	ws := t.TempDir()
	mp, err := process.Start(ctx, process.Spec{
		Command:      "/bin/sh",
		Args:         []string{"-c", "sleep 30 & wait"},
		Dir:          ws,
		Stdout:       &stdout,
		Stderr:       &stderr,
		GraceTimeout: 100 * time.Millisecond,
		ConnRegistry: conns,
		SessionID:    "sess-proc-1",
		AgentID:      "agent-proc",
		Sandbox: config.Sandbox{
			MaxOpenFiles:  256,
			MaxFileSizeMB: 16,
		},
	})
	if err != nil {
		t.Fatalf("process.Start: %v", err)
	}
	if mp.PID() <= 0 {
		t.Fatalf("expected positive child PID, got %d", mp.PID())
	}

	// Kill switch registry close immediately terminates the process tree without hanging.
	done := make(chan error, 1)
	go func() {
		done <- mp.Wait()
	}()
	if closed := conns.CloseMatching(false, "", "agent-proc"); closed != 1 {
		t.Fatalf("expected 1 closed handle for agent-proc, got %d", closed)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("supervised child tree did not terminate promptly on kill switch close")
	}
}

func TestDarwinSeatbeltOrSandboxEnablement(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt test")
	}
	caps := process.ProbeCapabilities()
	if !caps.Seatbelt {
		t.Skip("sandbox-exec absent on host")
	}

	ws := t.TempDir()
	var stdout, stderr bytes.Buffer
	err := process.RunManaged(t.Context(), process.Spec{
		Command: "/bin/sh",
		Args:    []string{"-c", "echo ok > " + filepath.Join(ws, "out.txt")},
		Dir:     ws,
		Stdout:  &stdout,
		Stderr:  &stderr,
		Sandbox: config.Sandbox{
			Enabled:   true,
			Workspace: ws,
		},
	})
	if err != nil {
		t.Fatalf("sandboxed workspace write failed: %v stderr=%s", err, stderr.String())
	}
	data, rerr := os.ReadFile(filepath.Join(ws, "out.txt"))
	if rerr != nil || strings.TrimSpace(string(data)) != "ok" {
		t.Fatalf("expected out.txt='ok', err=%v data=%q", rerr, string(data))
	}

	// Writing outside workspace (into another temp dir) MUST fail under Seatbelt!
	outsideDir := t.TempDir()
	var outErrBuf bytes.Buffer
	errOutside := process.RunManaged(t.Context(), process.Spec{
		Command: "/bin/sh",
		Args:    []string{"-c", "echo escape > " + filepath.Join(outsideDir, "escape.txt")},
		Dir:     ws,
		Stderr:  &outErrBuf,
		Sandbox: config.Sandbox{
			Enabled:   true,
			Workspace: ws,
		},
	})
	if errOutside == nil {
		t.Fatal("Seatbelt sandbox should deny write outside workspace")
	}
}
