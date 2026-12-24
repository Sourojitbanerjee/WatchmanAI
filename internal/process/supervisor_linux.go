// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package process

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// ProbeCapabilities inspects Linux process isolation and rlimit availability.
func ProbeCapabilities() Capabilities {
	caps := Capabilities{
		OS:                "linux",
		Arch:              runtime.GOARCH,
		ProcessGroupKill:  true,
		ParentDeathSignal: true,
		RLimits:           true,
		NoFileLimit:       true,
		FileSizeLimit:     true,
		CoreDumpDisable:   true,
		MemoryLimit:       true,
	}

	if lsm, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil {
		caps.Landlock = strings.Contains(string(lsm), "landlock")
	}
	if maxNS, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil {
		if n, conv := strconv.Atoi(strings.TrimSpace(string(maxNS))); conv == nil && n > 0 {
			caps.UserNamespaces = true
		}
	}
	caps.NetworkDeny = true
	caps.Notes = []string{
		"Setpgid process-group teardown, PR_SET_PDEATHSIG=SIGTERM, and prlimit64 resource caps are enforced on supervised child PIDs.",
		"sandbox.network_mode=deny starts the child in a new network namespace (CLONE_NEWNET) with no external interfaces and loopback down. It requires CAP_SYS_ADMIN/root and fails closed if the namespace cannot be created; the child cannot reach the Watchman proxy in this mode.",
		"Landlock/seccomp kernel confinement is not applied; Watchman does not fake those controls.",
	}
	caps.HonestSummary = fmt.Sprintf("linux/%s: pgroup+pdeathsig+prlimit64 active; network_mode=deny uses CLONE_NEWNET (requires CAP_SYS_ADMIN, fails closed); landlock_lsm=%v userns_sysctl=%v",
		caps.Arch, caps.Landlock, caps.UserNamespaces)
	return caps
}

func configureProcessAttrs(cmd *exec.Cmd, sb config.Sandbox, killTree bool) string {
	attrs := &syscall.SysProcAttr{}
	var labels []string
	if killTree {
		attrs.Setpgid = true
		attrs.Pdeathsig = syscall.SIGTERM
		labels = append(labels, "pgroup+pdeathsig")
	}
	if sb.NetworkMode == config.SandboxNetworkDeny {
		// CLONE_NEWNET gives the child only an isolated loopback/network
		// namespace. It fails closed at Start when the caller lacks permission.
		attrs.Cloneflags |= syscall.CLONE_NEWNET
		labels = append(labels, "network_deny=netns")
	}
	if len(labels) == 0 {
		return ""
	}
	cmd.SysProcAttr = attrs
	return strings.Join(labels, "+")
}

func preparePlatformCommand(command string, args []string, _ string, sb config.Sandbox, _ Capabilities) (string, []string, []string, func(), error) {
	if sb.Strict && !sb.BestEffort {
		// Linux strict mode enforces PRLIMIT64 after start and Pdeathsig+Setpgid.
	}
	return command, args, nil, nil, nil
}

func applyPostStartPlatformLimits(cmd *exec.Cmd, sb config.Sandbox, _ Capabilities) ([]string, any, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil, nil, nil
	}
	pid := cmd.Process.Pid
	var applied []string

	setLimit := func(resource int, newVal uint64, label string) error {
		var cur syscall.Rlimit
		if err := prlimitGet(pid, resource, &cur); err == nil {
			// Only clamp down (never raise an existing stricter OS limit without privilege).
			if cur.Max < newVal {
				newVal = cur.Max
			}
		}
		target := syscall.Rlimit{Cur: newVal, Max: newVal}
		if err := prlimitSet(pid, resource, &target); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		applied = append(applied, label)
		return nil
	}

	if sb.DisableCoreDumps == nil || *sb.DisableCoreDumps {
		if err := setLimit(syscall.RLIMIT_CORE, 0, "rlimit_core=0"); err != nil {
			return applied, nil, err
		}
	}
	if sb.MaxOpenFiles > 0 {
		if err := setLimit(syscall.RLIMIT_NOFILE, uint64(sb.MaxOpenFiles), "rlimit_nofile"); err != nil {
			return applied, nil, err
		}
	}
	if sb.MaxFileSizeMB > 0 {
		bytesLimit := uint64(sb.MaxFileSizeMB) * 1024 * 1024
		if err := setLimit(syscall.RLIMIT_FSIZE, bytesLimit, "rlimit_fsize"); err != nil {
			return applied, nil, err
		}
	}
	if sb.MaxMemoryMB > 0 {
		memBytes := uint64(sb.MaxMemoryMB) * 1024 * 1024
		if err := setLimit(syscall.RLIMIT_AS, memBytes, "rlimit_as"); err != nil {
			return applied, nil, err
		}
	}
	return applied, nil, nil
}

func prlimitGet(pid, resource int, old *syscall.Rlimit) error {
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PRLIMIT64,
		uintptr(pid),
		uintptr(resource),
		0,
		uintptr(unsafe.Pointer(old)), //nolint:gosec
		0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func prlimitSet(pid, resource int, newLim *syscall.Rlimit) error {
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PRLIMIT64,
		uintptr(pid),
		uintptr(resource),
		uintptr(unsafe.Pointer(newLim)), //nolint:gosec
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func cleanupPlatformHandle(_ any) {}
