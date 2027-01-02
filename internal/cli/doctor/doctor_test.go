// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package doctor

import "testing"

func TestDoctorRunDefaults(t *testing.T) {
	rep := Run("")
	if len(rep.Checks) == 0 {
		t.Fatal("expected doctor checks")
	}
	if rep.Capabilities.Summary() == "" {
		t.Fatal("expected non-empty capability summary")
	}
	if rep.Fail != 0 {
		t.Fatalf("expected 0 fails on built-in defaults, got %+v", rep)
	}
}
