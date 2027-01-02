// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package process

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Linux Landlock ABI syscalls (identical numbers on amd64 and arm64 since Linux 5.13).
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1

	// Landlock filesystem access flags (ABI v1–v3).
	landlockAccessFSExecute     uint64 = 1 << 0
	landlockAccessFSWriteFile   uint64 = 1 << 1
	landlockAccessFSReadFile    uint64 = 1 << 2
	landlockAccessFSReadDir     uint64 = 1 << 3
	landlockAccessFSRemoveDir   uint64 = 1 << 4
	landlockAccessFSRemoveFile  uint64 = 1 << 5
	landlockAccessFSMakeChar    uint64 = 1 << 6
	landlockAccessFSMakeDir     uint64 = 1 << 7
	landlockAccessFSMakeReg     uint64 = 1 << 8
	landlockAccessFSMakeSock    uint64 = 1 << 9
	landlockAccessFSMakeFIFO    uint64 = 1 << 10
	landlockAccessFSMakeBlock   uint64 = 1 << 11
	landlockAccessFSMakeSym     uint64 = 1 << 12
	landlockAccessFSRefer       uint64 = 1 << 13 // ABI v2
	landlockAccessFSTruncate    uint64 = 1 << 14 // ABI v3
	landlockAccessNetBindTCP    uint64 = 1 << 0  // ABI v4
	landlockAccessNetConnectTCP uint64 = 1 << 1  // ABI v4

	prSetNoNewPrivs = 38
	prSetSeccomp    = 22
	seccompModeFilt = 2

	oPath    = 0x200000
	oCloexec = syscall.O_CLOEXEC
)

// ConfinementSpec describes kernel Landlock + seccomp-BPF confinement applied
// in Watchman's pre-exec helper strictly before execve of the target command.
type ConfinementSpec struct {
	Landlock       bool     `json:"landlock,omitempty"`
	Seccomp        bool     `json:"seccomp,omitempty"`
	DenyNetwork    bool     `json:"deny_network,omitempty"`
	ReadOnlyPaths  []string `json:"read_only_paths,omitempty"`
	ReadWritePaths []string `json:"read_write_paths,omitempty"`
	TargetPath     string   `json:"target_path,omitempty"`
}

func (c ConfinementSpec) enabled() bool {
	return c.Landlock || c.Seccomp
}

// landlockABIVersion probes the running kernel's supported Landlock ABI version.
func landlockABIVersion() (int, error) {
	v, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0, errno
	}
	return int(v), nil
}

// seccompAvailable reports whether seccomp BPF filtering is supported on this host.
func seccompAvailable() bool {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return false
	}
	_, err := os.Stat("/proc/self/status")
	return err == nil
}

func setNoNewPrivs() error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	return nil
}

func applyLandlock(spec ConfinementSpec) error {
	abi, err := landlockABIVersion()
	if err != nil {
		return fmt.Errorf("landlock unsupported by kernel: %w", err)
	}
	if abi < 1 {
		return fmt.Errorf("landlock ABI version %d < 1", abi)
	}
	if err := setNoNewPrivs(); err != nil {
		return err
	}

	fsMask := landlockAccessFSExecute |
		landlockAccessFSWriteFile |
		landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSRemoveDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSMakeChar |
		landlockAccessFSMakeDir |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeSock |
		landlockAccessFSMakeFIFO |
		landlockAccessFSMakeBlock |
		landlockAccessFSMakeSym
	if abi >= 2 {
		fsMask |= landlockAccessFSRefer
	}
	if abi >= 3 {
		fsMask |= landlockAccessFSTruncate
	}

	var netMask uint64
	if spec.DenyNetwork && abi >= 4 {
		netMask = landlockAccessNetBindTCP | landlockAccessNetConnectTCP
	}

	var attrBuf [16]byte
	binary.LittleEndian.PutUint64(attrBuf[0:8], fsMask)
	attrSize := uintptr(8)
	if netMask != 0 {
		binary.LittleEndian.PutUint64(attrBuf[8:16], netMask)
		attrSize = 16
	}

	rulesetFD, _, errno := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attrBuf[0])), attrSize, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer func() { _ = syscall.Close(int(rulesetFD)) }()

	roAccess := landlockAccessFSExecute | landlockAccessFSReadFile | landlockAccessFSReadDir
	rwAccess := fsMask &^ (landlockAccessFSMakeChar | landlockAccessFSMakeBlock)

	roDefaults := []string{
		"/usr", "/lib", "/lib64", "/bin", "/sbin",
		"/etc/ssl", "/etc/ld.so.cache", "/etc/resolv.conf",
		"/etc/nsswitch.conf", "/etc/passwd", "/etc/group",
		"/dev/null", "/dev/urandom", "/dev/zero", "/proc/self",
	}
	if spec.TargetPath != "" {
		if abs, aerr := filepath.Abs(spec.TargetPath); aerr == nil {
			roDefaults = append(roDefaults, abs)
		}
	}
	for _, p := range append(roDefaults, spec.ReadOnlyPaths...) {
		if err := addLandlockPathRule(int(rulesetFD), p, roAccess); err != nil && !isIgnorablePathErr(err) {
			return fmt.Errorf("landlock read-only rule %q: %w", p, err)
		}
	}
	for _, p := range spec.ReadWritePaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if err := addLandlockPathRule(int(rulesetFD), p, rwAccess); err != nil {
			return fmt.Errorf("landlock read-write rule %q: %w", p, err)
		}
	}

	// Note: when DenyNetwork is true and ABI >= 4, omitting any
	// LANDLOCK_RULE_NET_PORT rule denies all TCP bind/connect calls.
	if _, _, errno := syscall.Syscall(sysLandlockRestrictSelf, rulesetFD, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func addLandlockPathRule(rulesetFD int, path string, access uint64) error {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" {
		return nil
	}
	fd, err := syscall.Open(clean, oPath|oCloexec, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()

	// Landlock rejects directory-only access flags when parent_fd refers to a
	// regular file (EINVAL). Strip them dynamically using fstat.
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		dirOnly := landlockAccessFSReadDir |
			landlockAccessFSRemoveDir |
			landlockAccessFSRemoveFile |
			landlockAccessFSMakeChar |
			landlockAccessFSMakeDir |
			landlockAccessFSMakeReg |
			landlockAccessFSMakeSock |
			landlockAccessFSMakeFIFO |
			landlockAccessFSMakeBlock |
			landlockAccessFSMakeSym |
			landlockAccessFSRefer
		access &^= dirOnly
	}
	if access == 0 {
		return nil
	}

	// landlock_path_beneath_attr is packed: u64 allowed_access (8 bytes) + s32 parent_fd (4 bytes) = 12 bytes.
	var pb [12]byte
	binary.LittleEndian.PutUint64(pb[0:8], access)
	binary.LittleEndian.PutUint32(pb[8:12], uint32(int32(fd)))

	_, _, errno := syscall.Syscall6(
		sysLandlockAddRule,
		uintptr(rulesetFD),
		landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&pb[0])),
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func isIgnorablePathErr(err error) bool {
	return err == syscall.ENOENT || err == syscall.ENOTDIR
}

// BPF instruction constants (classic seccomp-BPF).
const (
	bpfLD  uint16 = 0x00
	bpfW   uint16 = 0x00
	bpfABS uint16 = 0x20
	bpfJMP uint16 = 0x05
	bpfJEQ uint16 = 0x10
	bpfK   uint16 = 0x00
	bpfRET uint16 = 0x06

	seccompRetKillProcess uint32 = 0x80000000
	seccompRetAllow       uint32 = 0x7fff0000
	seccompRetErrno       uint32 = 0x00050000

	offsetSyscallNr  uint32 = 0
	offsetAuditArch  uint32 = 4
	offsetArg0Low    uint32 = 16
	auditArchX8664   uint32 = 0xC000003E
	auditArchAArch64 uint32 = 0xC00000B7

	afInet    uint32 = 2
	afInet6   uint32 = 10
	afNetlink uint32 = 16
	afPacket  uint32 = 17
)

type sockFilter struct {
	Code uint16
	JT   uint8
	JF   uint8
	K    uint32
}

type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *sockFilter
}

func archSeccompTable() (auditArch uint32, socketNR uint32, blocked []uint32, ok bool) {
	switch runtime.GOARCH {
	case "amd64":
		return auditArchX8664, 41, []uint32{
			101, // ptrace
			155, // pivot_root
			161, // chroot
			165, // mount
			166, // umount2
			167, // swapon
			168, // swapoff
			169, // reboot
			175, // init_module
			176, // delete_module
			246, // kexec_load
			248, // add_key
			249, // request_key
			250, // keyctl
			272, // unshare
			304, // open_by_handle_at
			308, // setns
			310, // process_vm_readv
			311, // process_vm_writev
			313, // finit_module
			320, // kexec_file_load
			321, // bpf
			323, // userfaultfd
			425, // io_uring_setup
		}, true
	case "arm64":
		return auditArchAArch64, 198, []uint32{
			39,  // umount2
			40,  // mount
			41,  // pivot_root
			51,  // chroot
			97,  // unshare
			104, // kexec_load
			105, // init_module
			106, // delete_module
			117, // ptrace
			142, // reboot
			217, // add_key
			218, // request_key
			219, // keyctl
			224, // swapon
			225, // swapoff
			265, // open_by_handle_at
			268, // setns
			270, // process_vm_readv
			271, // process_vm_writev
			273, // finit_module
			280, // bpf
			282, // userfaultfd
			294, // kexec_file_load
			425, // io_uring_setup
		}, true
	default:
		return 0, 0, nil, false
	}
}

func buildSeccompProgram(denyNetwork bool) ([]sockFilter, error) {
	auditArch, socketNR, blocked, ok := archSeccompTable()
	if !ok {
		return nil, fmt.Errorf("seccomp-bpf unsupported on arch %s", runtime.GOARCH)
	}
	retDeny := seccompRetErrno | uint32(syscall.EPERM)
	retNetDeny := seccompRetErrno | uint32(syscall.EACCES)

	prog := make([]sockFilter, 0, 16+len(blocked)*2)
	// 1. Validate audit architecture (blocks x32 / 32-bit compat syscall confusion).
	prog = append(prog,
		sockFilter{Code: bpfLD | bpfW | bpfABS, K: offsetAuditArch},
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 1, JF: 0, K: auditArch},
		sockFilter{Code: bpfRET | bpfK, K: seccompRetKillProcess},
		// 2. Load syscall number.
		sockFilter{Code: bpfLD | bpfW | bpfABS, K: offsetSyscallNr},
	)
	// 3. Deny dangerous escape / kernel-surface syscalls.
	for _, nr := range blocked {
		prog = append(prog,
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 1, K: nr},
			sockFilter{Code: bpfRET | bpfK, K: retDeny},
		)
	}
	// 4. Optional network denial on socket(AF_INET|AF_INET6|AF_NETLINK|AF_PACKET).
	if denyNetwork {
		// Jump past the 10-instruction network block when syscall != socket.
		prog = append(prog,
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 9, K: socketNR},
			sockFilter{Code: bpfLD | bpfW | bpfABS, K: offsetArg0Low},
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 1, K: afInet},
			sockFilter{Code: bpfRET | bpfK, K: retNetDeny},
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 1, K: afInet6},
			sockFilter{Code: bpfRET | bpfK, K: retNetDeny},
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 1, K: afNetlink},
			sockFilter{Code: bpfRET | bpfK, K: retNetDeny},
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 1, K: afPacket},
			sockFilter{Code: bpfRET | bpfK, K: retNetDeny},
		)
	}
	prog = append(prog, sockFilter{Code: bpfRET | bpfK, K: seccompRetAllow})
	return prog, nil
}

func applySeccomp(denyNetwork bool) error {
	prog, err := buildSeccompProgram(denyNetwork)
	if err != nil {
		return err
	}
	if err := setNoNewPrivs(); err != nil {
		return err
	}
	fprog := sockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PRCTL,
		prSetSeccomp,
		seccompModeFilt,
		uintptr(unsafe.Pointer(&fprog)),
		0, 0, 0,
	)
	if errno != 0 {
		return fmt.Errorf("prctl(PR_SET_SECCOMP): %w", errno)
	}
	return nil
}

func applyConfinement(spec ConfinementSpec) ([]string, error) {
	var labels []string
	if spec.Landlock {
		if err := applyLandlock(spec); err != nil {
			return nil, fmt.Errorf("landlock confinement: %w", err)
		}
		labels = append(labels, "landlock")
	}
	if spec.Seccomp {
		if err := applySeccomp(spec.DenyNetwork); err != nil {
			return nil, fmt.Errorf("seccomp confinement: %w", err)
		}
		labels = append(labels, "seccomp_bpf")
	}
	return labels, nil
}
