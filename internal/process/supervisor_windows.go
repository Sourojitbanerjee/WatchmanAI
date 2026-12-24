// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package process

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

var (
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject      = modKernel32.NewProc("TerminateJobObject")
)

const (
	winJobObjectExtendedLimitInfo  = 9
	winJobLimitKillOnJobClose      = 0x00002000
	winJobLimitProcessMemory       = 0x00000100
	winProcessSetQuotaAndTerminate = 0x1F0FFF // PROCESS_ALL_ACCESS
	winCreateNewProcessGroup       = 0x00000200
)

type winIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type winJobBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type winJobExtendedLimitInfo struct {
	BasicLimitInformation winJobBasicLimitInfo
	IoInfo                winIOCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// ProbeCapabilities accurately reports Windows Job Object capabilities.
func ProbeCapabilities() Capabilities {
	return Capabilities{
		OS:               "windows",
		Arch:             runtime.GOARCH,
		ProcessGroupKill: true,
		JobObjects:       true,
		MemoryLimit:      true,
		HonestSummary:    fmt.Sprintf("windows/%s: Win32 JobObject KILL_ON_JOB_CLOSE + process-group tree kill active; POSIX rlimits/Landlock/Seatbelt unavailable", runtime.GOARCH),
		Notes: []string{
			"Windows supervises child trees via Win32 Job Objects (KILL_ON_JOB_CLOSE and optional ProcessMemoryLimit).",
			"POSIX rlimits, Seatbelt, and Linux Landlock/seccomp do not exist on Windows.",
		},
	}
}

func configureProcessAttrs(cmd *exec.Cmd, _ config.Sandbox, killTree bool) string {
	if !killTree {
		return ""
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winCreateNewProcessGroup,
	}
	return "win_process_group"
}

func preparePlatformCommand(command string, args []string, _ string, sb config.Sandbox, _ Capabilities) (string, []string, []string, func(), error) {
	if sb.NetworkMode == config.SandboxNetworkDeny {
		return "", nil, nil, nil, fmt.Errorf("%w: network_mode=deny is not enforceable on windows; use host firewall or container egress policy", ErrUnsupported)
	}
	return command, args, nil, nil, nil
}

func applyPostStartPlatformLimits(cmd *exec.Cmd, sb config.Sandbox, _ Capabilities) ([]string, any, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil, nil, nil
	}
	jobH, _, callErr := procCreateJobObjectW.Call(0, 0)
	if jobH == 0 {
		return nil, nil, fmt.Errorf("CreateJobObjectW: %w", callErr)
	}
	job := syscall.Handle(jobH)

	var ext winJobExtendedLimitInfo
	ext.BasicLimitInformation.LimitFlags = winJobLimitKillOnJobClose
	applied := []string{"job_kill_on_close"}
	if sb.MaxMemoryMB > 0 {
		ext.BasicLimitInformation.LimitFlags |= winJobLimitProcessMemory
		ext.ProcessMemoryLimit = uintptr(sb.MaxMemoryMB) * 1024 * 1024
		applied = append(applied, "job_memory_limit")
	}
	r1, _, setErr := procSetInformationJobObject.Call(
		uintptr(job),
		winJobObjectExtendedLimitInfo,
		uintptr(unsafe.Pointer(&ext)), //nolint:gosec
		unsafe.Sizeof(ext),
	)
	if r1 == 0 {
		_ = syscall.CloseHandle(job)
		return nil, nil, fmt.Errorf("SetInformationJobObject: %w", setErr)
	}
	procH, err := syscall.OpenProcess(winProcessSetQuotaAndTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = syscall.CloseHandle(job)
		return nil, nil, fmt.Errorf("OpenProcess: %w", err)
	}
	defer syscall.CloseHandle(procH)

	a1, _, assignErr := procAssignProcessToJobObj.Call(uintptr(job), uintptr(procH))
	if a1 == 0 {
		_ = syscall.CloseHandle(job)
		return nil, nil, fmt.Errorf("AssignProcessToJobObject: %w", assignErr)
	}
	return applied, job, nil
}

func signalPlatformGraceful(cmd *exec.Cmd, _ int, _ bool) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Signal(os.Interrupt)
}

func killPlatformTree(cmd *exec.Cmd, _ int, _ bool, pdata any) error {
	if job, ok := pdata.(syscall.Handle); ok && job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
	}
	if cmd != nil && cmd.Process != nil {
		return cmd.Process.Kill()
	}
	return nil
}

func cleanupPlatformHandle(pdata any) {
	if job, ok := pdata.(syscall.Handle); ok && job != 0 {
		_ = syscall.CloseHandle(job)
	}
}
