// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package process_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
)

// TestPhase16NetworkHelperProcess is a subprocess helper that exits 0 only if
// it can establish a direct TCP connection to WATCHMAN_NET_HELPER_TARGET.
func TestPhase16NetworkHelperProcess(t *testing.T) {
	if os.Getenv("WATCHMAN_NET_HELPER") != "1" {
		return
	}
	target := os.Getenv("WATCHMAN_NET_HELPER_TARGET")
	conn, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	_ = conn.Close()
	os.Exit(0)
}

// TestPhase16DirectChildNetworkBypassAndDenyMode demonstrates both facts:
//   - with network_mode=inherit (the default), a supervised child can open a
//     direct TCP socket and bypass Watchman (R-01);
//   - with network_mode=deny, an OS-enforced network block prevents that socket.
//
// The macOS Seatbelt block is verified live. Linux uses CLONE_NEWNET and is
// skipped only when this host/test process lacks permission to create a network
// namespace; Windows and other Unix variants fail closed with ErrUnsupported.
func TestPhase16DirectChildNetworkBypassAndDenyMode(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("subprocess network test unsupported on WebAssembly")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 16)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()
	target := ln.Addr().String()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	runHelper := func(networkMode string, wantSuccess bool) error {
		args := []string{"-test.run=^TestPhase16NetworkHelperProcess$"}
		var stdout, stderr bytes.Buffer
		ws := t.TempDir()
		mp, startErr := process.Start(context.Background(), process.Spec{
			Command: exe,
			Args:    args,
			Dir:     ws,
			Stdout:  &stdout,
			Stderr:  &stderr,
			Env: []string{
				"WATCHMAN_NET_HELPER=1",
				"WATCHMAN_NET_HELPER_TARGET=" + target,
			},
			GraceTimeout: 2 * time.Second,
			Sandbox: config.Sandbox{
				Enabled:     true,
				NetworkMode: networkMode,
				Workspace:   ws,
			},
		})
		if startErr != nil {
			return startErr
		}
		waitErr := mp.Wait()
		if wantSuccess && waitErr != nil {
			t.Fatalf("inherit-mode helper failed unexpectedly: %v stderr=%s", waitErr, stderr.String())
		}
		return waitErr
	}

	// Default behavior: direct child socket succeeds, proving R-01 bypass.
	if err := runHelper(config.SandboxNetworkInherit, true); err != nil {
		t.Fatalf("inherit helper: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("expected inherit-mode child to connect directly to the listener")
	}

	caps := process.ProbeCapabilities()
	if !caps.NetworkDeny {
		if runtime.GOOS == "windows" {
			_, startErr := process.Start(context.Background(), process.Spec{
				Command: exe,
				Args:    []string{"-test.run=^TestPhase16NetworkHelperProcess$"},
				Dir:     t.TempDir(),
				Sandbox: config.Sandbox{Enabled: true, NetworkMode: config.SandboxNetworkDeny, Workspace: t.TempDir()},
			})
			if !errors.Is(startErr, process.ErrUnsupported) {
				t.Fatalf("windows network_mode=deny start error=%v, want ErrUnsupported", startErr)
			}
			return
		}
		t.Fatalf("platform %s reports no network deny mechanism: %+v", runtime.GOOS, caps)
	}

	denyErr := runHelper(config.SandboxNetworkDeny, false)
	if runtime.GOOS == "linux" && denyErr != nil && (errors.Is(denyErr, syscall.EPERM) || errors.Is(denyErr, syscall.EACCES)) {
		t.Skipf("CLONE_NEWNET unavailable in this test environment (requires CAP_SYS_ADMIN): %v", denyErr)
	}
	if denyErr == nil {
		t.Fatal("network_mode=deny child was able to open a direct TCP connection")
	}
}

func TestPhase16SandboxNetworkModeCapabilities(t *testing.T) {
	t.Parallel()
	caps := process.ProbeCapabilities()
	if caps.Summary() == "" {
		t.Fatal("capability summary must not be empty")
	}
	if runtime.GOOS == "darwin" && caps.Seatbelt && !caps.NetworkDeny {
		t.Fatalf("darwin Seatbelt should report network_mode=deny support: %+v", caps)
	}
}
