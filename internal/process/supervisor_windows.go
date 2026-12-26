// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package process

import (
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	modNtdll                     = syscall.NewLazyDLL("ntdll.dll")
	procCreateJobObjectW         = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj    = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = modKernel32.NewProc("TerminateJobObject")
	procGenerateConsoleCtrlEvent = modKernel32.NewProc("GenerateConsoleCtrlEvent")
	procNtResumeProcess          = modNtdll.NewProc("NtResumeProcess")
)

const (
	winJobObjectExtendedLimitInfo = 9
	winJobLimitKillOnJobClose     = 0x00002000
	winJobLimitProcessMemory      = 0x00000100
	winProcessAssignRights        = 0x0100 | 0x0001 | 0x0800 // PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME
	winCreateNewProcessGroup      = 0x00000200
	winCreateSuspended            = 0x00000004
	winCtrlBreakEvent             = 1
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
		HonestSummary:    fmt.Sprintf("windows/%s: suspended-launch Win32 JobObject KILL_ON_JOB_CLOSE + CTRL_BREAK graceful stop + process-group tree kill active; POSIX rlimits/Landlock/Seatbelt unavailable", runtime.GOARCH),
		Notes: []string{
			"Windows launches children suspended, assigns them to a configured Job Object, and resumes them with NtResumeProcess so no child code runs before Job limits apply.",
			"Graceful stop sends CTRL_BREAK_EVENT to the child process group; when no console is attached, forced Job Object termination runs after the grace timeout.",
			"POSIX rlimits, Seatbelt, and Linux Landlock/seccomp do not exist on Windows.",
		},
	}
}

func configureProcessAttrs(cmd *exec.Cmd, _ config.Sandbox, killTree bool) string {
	// The child is always created suspended and in its own process group so the
	// Job Object can be assigned before any child code executes and CTRL_BREAK
	// can target the child group.
	flags := uint32(winCreateNewProcessGroup | winCreateSuspended)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
	if killTree {
		return "win_process_group"
	}
	return "win_suspended_launch"
}

func preparePlatformCommand(_ *exec.Cmd, _ string, sb config.Sandbox, _ Capabilities) ([]string, any, func(), error) {
	if sb.NetworkMode == config.SandboxNetworkDeny {
		return nil, nil, nil, fmt.Errorf("%w: network_mode=deny is not enforceable on windows; use host firewall or container egress policy", ErrUnsupported)
	}
	return nil, nil, nil, nil
}

// MaybeRunHelper reports that no platform pre-exec helper is used on Windows.
func MaybeRunHelper() (bool, int) { return false, 0 }

func applyPostStartPlatformLimits(cmd *exec.Cmd, sb config.Sandbox, _ Capabilities, _ any) ([]string, any, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil, nil, nil
	}
	jobH, _, callErr := procCreateJobObjectW.Call(0, 0)
	if jobH == 0 {
		// The child is still suspended; make sure it cannot remain stuck.
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("CreateJobObjectW: %w", callErr)
	}
	job := syscall.Handle(jobH)
	cleanupJob := func() { _ = syscall.CloseHandle(job) }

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
		cleanupJob()
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("SetInformationJobObject: %w", setErr)
	}
	procH, err := syscall.OpenProcess(winProcessAssignRights, false, uint32(cmd.Process.Pid))
	if err != nil {
		cleanupJob()
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("OpenProcess: %w", err)
	}
	defer syscall.CloseHandle(procH)

	a1, _, assignErr := procAssignProcessToJobObj.Call(uintptr(job), uintptr(procH))
	if a1 == 0 {
		cleanupJob()
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("AssignProcessToJobObject: %w", assignErr)
	}
	// Resume only after the suspended child belongs to the configured Job Object.
	status, _, resumeErr := procNtResumeProcess.Call(uintptr(procH))
	if status != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
		cleanupJob()
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("NtResumeProcess: status=0x%x err=%v", status, resumeErr)
	}
	return applied, job, nil
}

func signalPlatformGraceful(cmd *exec.Cmd, pid int, _ bool) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if pid <= 0 {
		pid = cmd.Process.Pid
	}
	if pid <= 0 {
		return nil
	}
	// CTRL_BREAK_EVENT targets only the process group created with
	// CREATE_NEW_PROCESS_GROUP. Unlike os.Interrupt, Go supports this Win32
	// console-control path for console-attached children.
	r1, _, callErr := procGenerateConsoleCtrlEvent.Call(uintptr(winCtrlBreakEvent), uintptr(uint32(pid)))
	if r1 == 0 {
		return fmt.Errorf("GenerateConsoleCtrlEvent CTRL_BREAK_EVENT: %w", callErr)
	}
	return nil
}

func killPlatformTree(cmd *exec.Cmd, _ int, _ bool, pdata any) error {
	if job, ok := pdata.(syscall.Handle); ok && job != 0 {
		if r1, _, _ := procTerminateJobObject.Call(uintptr(job), 1); r1 != 0 {
			return nil
		}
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
