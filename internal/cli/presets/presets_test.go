// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package presets

import (
	"bytes"
	"strings"
	"testing"
)

func TestPresetsListAndPrint(t *testing.T) {
	t.Parallel()

	list := List()
	if len(list) != len(All) {
		t.Fatalf("List len = %d, want %d", len(list), len(All))
	}
	for _, info := range list {
		if info.Mode == "invalid" {
			t.Fatalf("preset %q invalid: %s", info.Name, info.Reachability)
		}
	}

	var buf bytes.Buffer
	if err := PrintList(&buf); err != nil {
		t.Fatalf("PrintList: %v", err)
	}
	out := buf.String()
	for _, name := range All {
		if !strings.Contains(out, name) {
			t.Fatalf("presets table missing %q:\n%s", name, out)
		}
	}
}
