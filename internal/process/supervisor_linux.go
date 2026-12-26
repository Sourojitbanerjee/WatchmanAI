// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package process

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

const rlimitHelperMarker = "__watchman_rlimit_helper_v1__"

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
		"Setpgid process-group teardown and PR_SET_PDEATHSIG=SIGTERM are enforced on supervised children.",
		"Resource limits are applied by a self-exec pre-exec helper that calls setrlimit before execve of the target; a handshake pipe confirms limits are set before the target executes.",
		"sandbox.network_mode=deny starts the child in a new network namespace (CLONE_NEWNET) with no external interfaces and loopback down. It requires CAP_SYS_ADMIN/root and fails closed if the namespace cannot be created; the child cannot reach the Watchman proxy in this mode.",
		"Landlock/seccomp kernel confinement is not applied; Watchman does not fake those controls.",
	}
	caps.HonestSummary = fmt.Sprintf("linux/%s: pgroup+pdeathsig+rlimit_pre_exec_helper active; network_mode=deny uses CLONE_NEWNET (requires CAP_SYS_ADMIN, fails closed); landlock_lsm=%v userns_sysctl=%v",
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

type linuxRLimitHandshake struct {
	read  *os.File
	write *os.File
}

func hasRLimitConfig(sb config.Sandbox) bool {
	core := sb.DisableCoreDumps == nil || *sb.DisableCoreDumps
	return core || sb.MaxOpenFiles > 0 || sb.MaxFileSizeMB > 0 || sb.MaxMemoryMB > 0
}

func rlimitLabels(sb config.Sandbox) []string {
	var labels []string
	if sb.DisableCoreDumps == nil || *sb.DisableCoreDumps {
		labels = append(labels, "rlimit_core=0")
	}
	if sb.MaxOpenFiles > 0 {
		labels = append(labels, "rlimit_nofile")
	}
	if sb.MaxFileSizeMB > 0 {
		labels = append(labels, "rlimit_fsize")
	}
	if sb.MaxMemoryMB > 0 {
		labels = append(labels, "rlimit_as")
	}
	return labels
}

func preparePlatformCommand(cmd *exec.Cmd, _ string, sb config.Sandbox, _ Capabilities) ([]string, any, func(), error) {
	if !hasRLimitConfig(sb) {
		return nil, nil, nil, nil
	}
	self, err := os.Executable()
	if err != nil || strings.TrimSpace(self) == "" {
		self = "/proc/self/exe"
	}
	if abs, aerr := filepath.Abs(self); aerr == nil {
		self = abs
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create rlimit helper handshake pipe: %w", err)
	}
	cleanup := func() {
		_ = readEnd.Close()
		_ = writeEnd.Close()
	}
	coreFlag := "0"
	if sb.DisableCoreDumps == nil || *sb.DisableCoreDumps {
		coreFlag = "1"
	}
	var nofile, fsize, mem uint64
	if sb.MaxOpenFiles > 0 {
		nofile = uint64(sb.MaxOpenFiles)
	}
	if sb.MaxFileSizeMB > 0 {
		fsize = uint64(sb.MaxFileSizeMB) * 1024 * 1024
	}
	if sb.MaxMemoryMB > 0 {
		mem = uint64(sb.MaxMemoryMB) * 1024 * 1024
	}
	targetPath := cmd.Path
	targetArgv0 := cmd.Args[0]
	targetArgs := append([]string(nil), cmd.Args[1:]...)
	helperArgs := []string{
		self,
		rlimitHelperMarker,
		coreFlag,
		strconv.FormatUint(nofile, 10),
		strconv.FormatUint(fsize, 10),
		strconv.FormatUint(mem, 10),
		targetPath,
		targetArgv0,
	}
	helperArgs = append(helperArgs, targetArgs...)
	cmd.Path = self
	cmd.Args = helperArgs
	// ExtraFiles[0] becomes fd 3 in the helper.
	cmd.ExtraFiles = append(cmd.ExtraFiles, writeEnd)
	return []string{"rlimit_pre_exec_helper"}, &linuxRLimitHandshake{read: readEnd, write: writeEnd}, cleanup, nil
}

// init runs before main/test entry points in any process that imports this
// package, so the self-exec rlimit helper works for the Watchman binary and for
// Go test binaries without requiring a custom main.
func init() {
	if handled, code := MaybeRunHelper(); handled {
		os.Exit(code)
	}
}

// MaybeRunHelper intercepts the private pre-exec argument marker, applies Linux
// rlimits before execve, reports success/failure on the handshake pipe, and
// then replaces itself with the requested target command.
func MaybeRunHelper() (bool, int) {
	if len(os.Args) < 2 || os.Args[1] != rlimitHelperMarker {
		return false, 0
	}
	status := os.NewFile(3, "watchman-rlimit-status")
	fail := func(message string) int {
		if status != nil {
			_, _ = fmt.Fprintf(status, "ERR %s\n", message)
			_ = status.Close()
		}
		_, _ = fmt.Fprintf(os.Stderr, "watchman rlimit helper: %s\n", message)
		return 1
	}
	if len(os.Args) < 8 {
		return true, fail("invalid helper arguments")
	}
	coreFlag := os.Args[2]
	parseLimit := func(index int) (uint64, bool) {
		v, err := strconv.ParseUint(os.Args[index], 10, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	nofile, ok := parseLimit(3)
	if !ok {
		return true, fail("invalid nofile limit")
	}
	fsize, ok := parseLimit(4)
	if !ok {
		return true, fail("invalid fsize limit")
	}
	mem, ok := parseLimit(5)
	if !ok {
		return true, fail("invalid address-space limit")
	}
	targetPath := os.Args[6]
	targetArgv0 := os.Args[7]

	apply := func(resource int, desired uint64, label string) error {
		var cur syscall.Rlimit
		if err := syscall.Getrlimit(resource, &cur); err == nil && cur.Max < desired {
			// Never raise a stricter existing hard limit.
			desired = cur.Max
		}
		next := syscall.Rlimit{Cur: desired, Max: desired}
		if err := syscall.Setrlimit(resource, &next); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		return nil
	}
	if coreFlag == "1" {
		if err := apply(syscall.RLIMIT_CORE, 0, "rlimit_core"); err != nil {
			return true, fail(err.Error())
		}
	}
	if nofile > 0 {
		if err := apply(syscall.RLIMIT_NOFILE, nofile, "rlimit_nofile"); err != nil {
			return true, fail(err.Error())
		}
	}
	if fsize > 0 {
		if err := apply(syscall.RLIMIT_FSIZE, fsize, "rlimit_fsize"); err != nil {
			return true, fail(err.Error())
		}
	}
	if mem > 0 {
		if err := apply(syscall.RLIMIT_AS, mem, "rlimit_as"); err != nil {
			return true, fail(err.Error())
		}
	}

	if status != nil {
		// Keep the status fd open through exec failure reporting, but close it
		// automatically when execve succeeds so the parent sees a clean EOF.
		syscall.CloseOnExec(3)
		if _, err := status.WriteString("OK\n"); err != nil {
			_ = status.Close()
			return true, fail("cannot write rlimit handshake: " + err.Error())
		}
	}
	targetArgv := append([]string{targetArgv0}, os.Args[8:]...)
	if err := syscall.Exec(targetPath, targetArgv, os.Environ()); err != nil {
		if status != nil {
			_, _ = fmt.Fprintf(status, "ERR exec: %v\n", err)
			_ = status.Close()
		}
		_, _ = fmt.Fprintf(os.Stderr, "watchman rlimit helper: exec %s: %v\n", targetPath, err)
		return true, 1
	}
	return true, 0
}

func applyPostStartPlatformLimits(cmd *exec.Cmd, sb config.Sandbox, _ Capabilities, preData any) ([]string, any, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil, nil, nil
	}
	handshake, ok := preData.(*linuxRLimitHandshake)
	if !ok || handshake == nil {
		return nil, nil, nil
	}
	if handshake.write != nil {
		_ = handshake.write.Close()
		handshake.write = nil
	}
	raw, err := io.ReadAll(io.LimitReader(handshake.read, 4096))
	if err != nil {
		return nil, nil, fmt.Errorf("rlimit helper handshake: %w", err)
	}
	if string(raw) != "OK\n" {
		message := strings.TrimSpace(string(raw))
		if message == "" {
			message = "helper exited before applying limits"
		}
		return nil, nil, fmt.Errorf("rlimit helper failed: %s", message)
	}
	return rlimitLabels(sb), nil, nil
}

func cleanupPlatformHandle(pdata any) {
	if handshake, ok := pdata.(*linuxRLimitHandshake); ok && handshake != nil {
		if handshake.read != nil {
			_ = handshake.read.Close()
			handshake.read = nil
		}
		if handshake.write != nil {
			_ = handshake.write.Close()
			handshake.write = nil
		}
	}
}
