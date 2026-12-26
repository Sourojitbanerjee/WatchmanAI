// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package process_test

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
)

func TestLinuxRLimitsAppliedBeforeTargetExec(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux rlimit helper test")
	}
	var out, errBuf bytes.Buffer
	err := process.RunManaged(t.Context(), process.Spec{
		Command: "/bin/sh",
		Args:    []string{"-c", `printf '%s:%s:%s\n' "$(ulimit -n)" "$(ulimit -c)" "$(ulimit -f)"`},
		Stdout:  &out,
		Stderr:  &errBuf,
		Sandbox: config.Sandbox{
			MaxOpenFiles:     64,
			MaxFileSizeMB:    1,
			MaxMemoryMB:      128,
			DisableCoreDumps: configBoolPtr(true),
		},
	})
	if err != nil {
		t.Fatalf("RunManaged with rlimit helper: %v stderr=%s", err, errBuf.String())
	}
	parts := strings.Split(strings.TrimSpace(out.String()), ":")
	if len(parts) != 3 {
		t.Fatalf("unexpected ulimit output %q", out.String())
	}
	if parts[0] != "64" {
		t.Fatalf("target nofile = %s, want 64", parts[0])
	}
	if parts[1] != "0" {
		t.Fatalf("target core limit = %s, want 0", parts[1])
	}
	if parts[2] == "" || parts[2] == "unlimited" {
		t.Fatalf("target file-size limit = %q, want finite", parts[2])
	}
}

func configBoolPtr(v bool) *bool { return &v }
