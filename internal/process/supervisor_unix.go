// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package process

import (
	"os"
	"os/exec"
	"syscall"
)

func signalPlatformGraceful(cmd *exec.Cmd, pid int, killTree bool) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if killTree && pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGTERM); err == nil {
			return nil
		}
	}
	return cmd.Process.Signal(syscall.SIGTERM)
}

func killPlatformTree(cmd *exec.Cmd, pid int, killTree bool, _ any) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if killTree && pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
			return nil
		}
	}
	return cmd.Process.Signal(os.Kill)
}
