// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package configs embeds Watchman's built-in YAML configuration presets.
package configs

import "embed"

//go:embed *.yaml
var presetFiles embed.FS

var filePresets = map[string]string{
	"strict":        "strict.yaml",
	"balanced":      "balanced.yaml",
	"audit":         "audit.yaml",
	"claude-code":   "claude-code.yaml",
	"cursor":        "cursor.yaml",
	"generic-agent": "generic-agent.yaml",
	"hostile-model": "hostile-model.yaml",
}

// Preset returns the embedded YAML bytes for a built-in preset name.
func Preset(name string) ([]byte, bool) {
	filename, ok := filePresets[name]
	if !ok {
		return nil, false
	}
	data, err := presetFiles.ReadFile(filename)
	if err != nil {
		return nil, false
	}
	return append([]byte(nil), data...), true
}
