// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package process

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

const seatbeltBin = "/usr/bin/sandbox-exec"

// ProbeCapabilities accurately inspects macOS process isolation support.
func ProbeCapabilities() Capabilities {
	_, err := os.Stat(seatbeltBin)
	seatbeltOK := err == nil
	return Capabilities{
		OS:               "darwin",
		Arch:             runtime.GOARCH,
		ProcessGroupKill: true,
		Seatbelt:         seatbeltOK,
		NetworkDeny:      seatbeltOK,
		HonestSummary: fmt.Sprintf("darwin/%s: pgroup tree kill active; seatbelt=%v (network_mode=deny supported); per-PID prlimit/Landlock/seccomp unsupported on macOS",
			runtime.GOARCH, seatbeltOK),
		Notes: []string{
			"macOS supports Setpgid process-group termination and Seatbelt (/usr/bin/sandbox-exec) filesystem restrictions.",
			"sandbox.network_mode=deny adds Seatbelt (deny network*) and blocks all child TCP/UDP/DNS; the child cannot reach the Watchman proxy in this mode.",
			"macOS does not provide Linux prlimit64, Landlock, user namespaces, or seccomp.",
		},
	}
}

func configureProcessAttrs(cmd *exec.Cmd, _ config.Sandbox, killTree bool) string {
	if !killTree {
		return ""
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	return "pgroup"
}

func preparePlatformCommand(cmd *exec.Cmd, workspace string, sb config.Sandbox, caps Capabilities) ([]string, any, func(), error) {
	denyNetwork := sb.NetworkMode == config.SandboxNetworkDeny
	if !sb.Enabled && !denyNetwork {
		return nil, nil, nil, nil
	}
	if strings.TrimSpace(workspace) == "" {
		return nil, nil, nil, fmt.Errorf("process sandbox workspace is required for Seatbelt confinement")
	}
	if !caps.Seatbelt {
		// network_mode=deny must fail closed even when best_effort sandboxing is requested.
		if denyNetwork || sb.Strict || !sb.BestEffort {
			return nil, nil, nil, fmt.Errorf("%w: macOS Seatbelt %s unavailable", ErrUnsupported, seatbeltBin)
		}
		return nil, nil, nil, nil
	}

	resolvedWS, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resolve workspace for Seatbelt: %w", err)
	}
	tmpDir, err := os.MkdirTemp("", "watchman-sb-*")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create sandbox temp dir: %w", err)
	}
	if rt, rerr := filepath.EvalSymlinks(tmpDir); rerr == nil {
		tmpDir = rt
	}

	profilePath := filepath.Join(tmpDir, "watchman.sb")
	profile := buildSeatbeltProfile(resolvedWS, tmpDir, denyNetwork)
	if err := os.WriteFile(profilePath, []byte(profile), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, nil, fmt.Errorf("write Seatbelt profile: %w", err)
	}

	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}
	targetPath := cmd.Path
	targetArgs := append([]string(nil), cmd.Args[1:]...)
	wrappedArgs := append([]string{seatbeltBin, "-f", profilePath, targetPath}, targetArgs...)
	cmd.Path = seatbeltBin
	cmd.Args = wrappedArgs
	labels := []string{"seatbelt"}
	if denyNetwork {
		labels = append(labels, "network_deny=seatbelt")
	}
	return labels, nil, cleanup, nil
}

func buildSeatbeltProfile(workspace, sandboxTmp string, denyNetwork bool) string {
	esc := func(p string) string {
		p = strings.ReplaceAll(p, `\`, `\\`)
		p = strings.ReplaceAll(p, `"`, `\"`)
		return p
	}
	var denySecretLines string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if rh, rerr := filepath.EvalSymlinks(home); rerr == nil {
			home = rh
		}
		for _, sub := range []string{".ssh", ".aws", ".gnupg", ".kube"} {
			denySecretLines += fmt.Sprintf("(deny file-read* file-write* (subpath %q))\n", esc(filepath.Join(home, sub)))
		}
	}
	networkRule := ""
	if denyNetwork {
		// Explicit deny after allow default blocks all child TCP/UDP/DNS and
		// loopback network access; stdio pipes remain available.
		networkRule = "(deny network*)\n"
	}
	return fmt.Sprintf(`(version 1)
(allow default)
%s%s(deny file-write* (subpath "/"))
(allow file-write* (subpath "%s"))
(allow file-write* (subpath "%s"))
(allow file-write* (literal "/dev/null"))
(allow file-write* (literal "/dev/zero"))
`, networkRule, denySecretLines, esc(workspace), esc(sandboxTmp))
}

func applyPostStartPlatformLimits(_ *exec.Cmd, _ config.Sandbox, _ Capabilities, _ any) ([]string, any, error) {
	return nil, nil, nil
}

func cleanupPlatformHandle(_ any) {}

// MaybeRunHelper reports that no platform pre-exec helper is used on macOS.
func MaybeRunHelper() (bool, int) { return false, 0 }
