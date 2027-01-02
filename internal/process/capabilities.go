// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package process implements cross-platform supervised subprocess lifecycle
// management, process-tree cleanup, sanitized environments, workspace boundary
// validation, platform resource limits, and explicit OS capability reporting.
package process

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrUnsupported indicates the requested OS isolation or resource limit primitive
// is not supported on the current host platform or configuration.
var ErrUnsupported = errors.New("process: isolation capability unsupported on this platform")

// Capabilities truthfully reports what OS process isolation and resource-limit
// primitives are available on the current host platform and build.
type Capabilities struct {
	OS                string   `json:"os"`
	Arch              string   `json:"arch"`
	ProcessGroupKill  bool     `json:"process_group_kill"`
	ParentDeathSignal bool     `json:"parent_death_signal"`
	RLimits           bool     `json:"rlimits"`
	NoFileLimit       bool     `json:"nofile_limit"`
	FileSizeLimit     bool     `json:"file_size_limit"`
	CoreDumpDisable   bool     `json:"core_dump_disable"`
	MemoryLimit       bool     `json:"memory_limit"`
	Seatbelt          bool     `json:"seatbelt"`
	JobObjects        bool     `json:"job_objects"`
	UserNamespaces    bool     `json:"user_namespaces"`
	Landlock          bool     `json:"landlock"`
	Seccomp           bool     `json:"seccomp"`
	NetworkDeny       bool     `json:"network_deny"`
	HonestSummary     string   `json:"honest_summary"`
	Notes             []string `json:"notes,omitempty"`
}

// Summary renders a compact single-line human-readable capability description.
func (c Capabilities) Summary() string {
	if c.HonestSummary != "" {
		return c.HonestSummary
	}
	return fmt.Sprintf("os=%s/%s pgroup=%v pdeathsig=%v rlimits=%v seatbelt=%v job_objects=%v",
		c.OS, c.Arch, c.ProcessGroupKill, c.ParentDeathSignal, c.RLimits, c.Seatbelt, c.JobObjects)
}

var dangerousRoots = []string{
	"/", "/tmp", "/home", "/etc", "/usr", "/var",
	"/private/tmp", "/private/var", "/private/etc",
	"/System/Volumes/Data/home",
}

var sensitiveChildren = []string{"/home", "/etc", "/usr", "/var", "/lib", "/lib64", "/Users", "/System"}

// ValidateWorkspace verifies that dir is a concrete directory safe to mount as
// a subprocess workspace (rejecting symlinks to filesystem roots, system paths,
// global /tmp, or the user's home directory).
func ValidateWorkspace(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return errors.New("workspace must not be empty")
	}
	resolved, err := filepath.EvalSymlinks(trimmed)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("workspace does not exist: %s", trimmed)
		}
		return fmt.Errorf("resolving workspace: %w", err)
	}
	if home, herr := os.UserHomeDir(); herr == nil && home != "" {
		if rh, rerr := filepath.EvalSymlinks(home); rerr == nil {
			home = rh
		}
		if resolved == home {
			return fmt.Errorf("workspace must not be home directory (%s)", home)
		}
	}
	for _, root := range dangerousRoots {
		if resolved == root {
			return fmt.Errorf("workspace must not be %s", root)
		}
	}
	if runtime.GOOS != "windows" {
		for _, child := range sensitiveChildren {
			if strings.HasPrefix(child, resolved+"/") {
				return fmt.Errorf("workspace %s is too broad (contains %s)", resolved, child)
			}
		}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("stat workspace: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("workspace is not a directory: %s", resolved)
	}
	return nil
}

var blockedEnvPrefixes = []string{
	"LD_PRELOAD=",
	"LD_LIBRARY_PATH=",
	"LD_AUDIT=",
	"LD_DEBUG=",
	"DYLD_INSERT_LIBRARIES=",
	"DYLD_LIBRARY_PATH=",
	"DYLD_FRAMEWORK_PATH=",
	"DYLD_FALLBACK_LIBRARY_PATH=",
	"BASH_ENV=",
	"ENV=",
	"CDPATH=",
	"IFS=",
	"PERL5OPT=",
	"PYTHONINSPECT=",
	"NODE_OPTIONS=",
	"RUBYOPT=",
	"GCONV_PATH=",
}

// SanitizeEnv returns a child environment derived from base with dynamic-linker
// and interpreter code-injection variables stripped, then appends explicit extra
// KEY=VALUE overrides.
func SanitizeEnv(base, extra []string) []string {
	merged := make(map[string]string, len(base)+len(extra))
	order := make([]string, 0, len(base)+len(extra))

	addKV := func(entry string, forceAllow bool) {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return
		}
		upperPrefix := strings.ToUpper(k) + "="
		if !forceAllow {
			for _, blocked := range blockedEnvPrefixes {
				if upperPrefix == blocked {
					return
				}
			}
		}
		if _, exists := merged[k]; !exists {
			order = append(order, k)
		}
		merged[k] = v
	}

	for _, e := range base {
		addKV(e, false)
	}
	for _, e := range extra {
		addKV(e, true)
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+merged[k])
	}
	return out
}
