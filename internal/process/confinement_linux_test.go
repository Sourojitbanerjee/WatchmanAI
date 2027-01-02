// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package process

import (
	"bytes"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestBuildSeccompProgramJumpBounds(t *testing.T) {
	t.Parallel()
	for _, denyNet := range []bool{false, true} {
		prog, err := buildSeccompProgram(denyNet)
		if err != nil {
			t.Fatalf("buildSeccompProgram(denyNet=%v): %v", denyNet, err)
		}
		if len(prog) == 0 {
			t.Fatalf("empty BPF program")
		}
		for i, ins := range prog {
			if ins.Code == (bpfJMP | bpfJEQ | bpfK) {
				if int(i)+1+int(ins.JT) >= len(prog) {
					t.Fatalf("denyNet=%v instruction %d JT=%d out of bounds (len=%d)", denyNet, i, ins.JT, len(prog))
				}
				if int(i)+1+int(ins.JF) >= len(prog) {
					t.Fatalf("denyNet=%v instruction %d JF=%d out of bounds (len=%d)", denyNet, i, ins.JF, len(prog))
				}
			}
		}
		if last := prog[len(prog)-1]; last.Code != (bpfRET|bpfK) || last.K != seccompRetAllow {
			t.Fatalf("denyNet=%v final instruction must be RET ALLOW, got %+v", denyNet, last)
		}
	}
}

func TestLinuxSeccompConfinementExec(t *testing.T) {
	var out, errBuf bytes.Buffer
	err := RunManaged(t.Context(), Spec{
		Command: "/bin/sh",
		Args:    []string{"-c", "echo confined-ok"},
		Stdout:  &out,
		Stderr:  &errBuf,
		Sandbox: config.Sandbox{
			Seccomp:          true,
			MaxOpenFiles:     64,
			MaxFileSizeMB:    1,
			DisableCoreDumps: boolPtrTest(true),
		},
	})
	if err != nil {
		t.Fatalf("RunManaged with seccomp failed: %v stderr=%s", err, errBuf.String())
	}
	if out.String() != "confined-ok\n" {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
}

func boolPtrTest(v bool) *bool { return &v }
