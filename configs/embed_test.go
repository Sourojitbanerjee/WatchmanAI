// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package configs_test

import (
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/configs"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestEmbeddedPresetsValidAndWatchmanBranded(t *testing.T) {
	t.Parallel()

	names := []string{
		"strict",
		"balanced",
		"audit",
		"claude-code",
		"cursor",
		"generic-agent",
		"hostile-model",
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw, ok := configs.Preset(name)
			if !ok {
				t.Fatalf("missing embedded preset %q", name)
			}
			lower := strings.ToLower(string(raw))
			for _, forbidden := range []string{"pipelock", "pipelab"} {
				if strings.Contains(lower, forbidden) {
					t.Fatalf("preset %q contains forbidden reference branding %q", name, forbidden)
				}
			}
			cfg, err := config.LoadBytes(raw)
			if err != nil {
				t.Fatalf("preset %q failed strict LoadBytes: %v", name, err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("preset %q failed Validate: %v", name, err)
			}
		})
	}

	if _, ok := configs.Preset("nonexistent"); ok {
		t.Fatal("expected unknown preset to return false")
	}
}
