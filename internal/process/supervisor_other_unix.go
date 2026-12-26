// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !linux && !darwin

package process

import (
	"fmt"
	"os/exec"
	"runtime"
	"syscall"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// ProbeCapabilities reports baseline POSIX process-group capabilities on non-Linux/macOS Unix hosts.
func ProbeCapabilities() Capabilities {
	return Capabilities{
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		ProcessGroupKill: true,
		HonestSummary:    fmt.Sprintf("%s/%s: POSIX process-group lifecycle management active; OS kernel containment/rlimit wrappers unavailable", runtime.GOOS, runtime.GOARCH),
		Notes:            []string{"Only Setpgid process-group cleanup is enforced on this Unix variant."},
	}
}

func configureProcessAttrs(cmd *exec.Cmd, _ config.Sandbox, killTree bool) string {
	if !killTree {
		return ""
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return "pgroup"
}

func preparePlatformCommand(_ *exec.Cmd, _ string, sb config.Sandbox, _ Capabilities) ([]string, any, func(), error) {
	if sb.NetworkMode == config.SandboxNetworkDeny {
		return nil, nil, nil, fmt.Errorf("%w: network_mode=deny unavailable on %s", ErrUnsupported, runtime.GOOS)
	}
	if sb.Strict && !sb.BestEffort {
		return nil, nil, nil, fmt.Errorf("%w: strict OS containment unavailable on %s", ErrUnsupported, runtime.GOOS)
	}
	return nil, nil, nil, nil
}

func applyPostStartPlatformLimits(_ *exec.Cmd, _ config.Sandbox, _ Capabilities, _ any) ([]string, any, error) {
	return nil, nil, nil
}

func cleanupPlatformHandle(_ any) {}

// MaybeRunHelper reports that no platform pre-exec helper is used on this Unix variant.
func MaybeRunHelper() (bool, int) { return false, 0 }
