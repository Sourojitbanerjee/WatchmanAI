// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPhase5EvidenceConfigDefaultsValidationAndConflictRejection(t *testing.T) {
	t.Parallel()

	def := config.Defaults()
	eff := def.EffectiveEvidence()
	if !eff.Enabled || eff.RecordingPolicy != config.EvidenceRecordingAll ||
		eff.RetentionDays != 30 || eff.MaxStorageBytes != 100*1024*1024 ||
		eff.FsyncPolicy != config.EvidenceFsyncEveryEntry || eff.FailPolicy != config.EvidenceFailClosed {
		t.Fatalf("unexpected default EffectiveEvidence: %+v", eff)
	}

	// Explicit evidence config + path resolution.
	raw := `version: 1
evidence:
  enabled: true
  storage_path: ./evidence-dir
  signing_key_path: ./keys/receipt.key.json
  public_key_path: ./keys/receipt.pub
  recording_policy: security_events
  retention_days: 14
  maximum_storage_bytes: 10485760
  fsync_policy: every_entry
  export_directory: ./exports
  verification_required: true
  fail_policy: fail_closed
`
	cfg, err := config.LoadBytes([]byte(raw))
	if err != nil {
		t.Fatalf("valid evidence YAML failed: %v", err)
	}
	eff2 := cfg.EffectiveEvidence()
	if !eff2.VerificationRequired || eff2.FailPolicy != config.EvidenceFailClosed ||
		eff2.RecordingPolicy != config.EvidenceRecordingSecurityEvents ||
		filepath.Clean(eff2.StoragePath) != "evidence-dir" ||
		filepath.Clean(eff2.ExportDirectory) != "exports" {
		t.Fatalf("unexpected loaded EffectiveEvidence: %+v", eff2)
	}

	// verification_required without keys warns cleanly (to keep embedded strict presets valid without hardcoded host paths).
	warnCfg, err := config.LoadBytes([]byte("version: 1\nevidence:\n  verification_required: true\n"))
	if err != nil {
		t.Fatalf("expected verification_required preset without host key paths to parse: %v", err)
	}
	warnings, err := warnCfg.ValidateWithWarnings()
	if err != nil || len(warnings) == 0 {
		t.Fatalf("expected non-fatal advisory warning when verification_required has no keys, got warnings=%+v err=%v", warnings, err)
	}

	// Reject contradictory evidence vs flight_recorder settings and invalid field values.
	conflicts := []string{
		"version: 1\nevidence:\n  enabled: true\nflight_recorder:\n  enabled: false\n",
		"version: 1\nevidence:\n  storage_path: /tmp/a\nflight_recorder:\n  dir: /tmp/b\n",
		"version: 1\nevidence:\n  signing_key_path: /tmp/k1\nflight_recorder:\n  signing_key_path: /tmp/k2\n",
		"version: 1\nevidence:\n  verification_required: true\n  enabled: false\n",
		"version: 1\nevidence:\n  recording_policy: invalid_mode\n",
		"version: 1\nevidence:\n  fsync_policy: lazy\n",
		"version: 1\nevidence:\n  retention_days: -1\n",
		"version: 1\nevidence:\n  maximum_storage_bytes: 12\n",
		"version: 1\nevidence:\n  fail_policy: ignore\n",
	}
	for i, c := range conflicts {
		if _, err := config.LoadBytes([]byte(c)); err == nil {
			t.Fatalf("case %d expected validation error for %q", i, strings.ReplaceAll(c, "\n", "; "))
		}
	}
}
