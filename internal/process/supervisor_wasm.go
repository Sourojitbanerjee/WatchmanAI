// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build js || wasip1

package process

import (
	"fmt"
	"os/exec"
	"runtime"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// ProbeCapabilities accurately reports absence of OS subprocess controls on WebAssembly targets.
func ProbeCapabilities() Capabilities {
	return Capabilities{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		HonestSummary: fmt.Sprintf("%s/%s: subprocess execution and OS containment unsupported on WebAssembly", runtime.GOOS, runtime.GOARCH),
		Notes:         []string{"WebAssembly targets cannot fork OS child processes or apply kernel limits."},
	}
}

func configureProcessAttrs(_ *exec.Cmd, _ config.Sandbox, _ bool) string { return "" }

func preparePlatformCommand(_ *exec.Cmd, _ string, _ config.Sandbox, _ Capabilities) ([]string, any, func(), error) {
	return nil, nil, nil, ErrUnsupported
}

func applyPostStartPlatformLimits(_ *exec.Cmd, _ config.Sandbox, _ Capabilities, _ any) ([]string, any, error) {
	return nil, nil, ErrUnsupported
}

func signalPlatformGraceful(_ *exec.Cmd, _ int, _ bool) error { return ErrUnsupported }

func killPlatformTree(_ *exec.Cmd, _ int, _ bool, _ any) error { return ErrUnsupported }

func cleanupPlatformHandle(_ any) {}

// MaybeRunHelper reports that no platform pre-exec helper is used on WebAssembly.
func MaybeRunHelper() (bool, int) { return false, 0 }
