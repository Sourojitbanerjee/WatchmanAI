// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestPhase7StreamingConfigDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	cfg := Defaults()
	if cfg.StreamingInspection.Enabled == nil || !*cfg.StreamingInspection.Enabled {
		t.Fatal("streaming_inspection must be enabled by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}

	bad := cfg.Clone()
	bad.StreamingInspection.WindowBytes = 1
	if err := bad.Validate(); err == nil {
		t.Fatal("expected invalid streaming window to fail validation")
	}

	bad2 := cfg.Clone()
	bad2.StreamingInspection.MaxEventBytes = 100
	bad2.StreamingInspection.MaxTotalBytes = 50
	if err := bad2.Validate(); err == nil {
		t.Fatal("expected max_total_bytes < max_event_bytes to fail validation")
	}

	bad3 := cfg.Clone()
	bad3.ToolChainDetection.TaintTTLSeconds = -1
	if err := bad3.Validate(); err == nil {
		t.Fatal("expected negative taint TTL to fail validation")
	}
}
