// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package jsonscan

import (
	"errors"
	"strings"
	"testing"
)

func TestRejectNonCanonicalFields_RejectsDuplicatesAndCaseFoldedAliases(t *testing.T) {
	type sample struct {
		HighestSeen map[string]uint64 `json:"highest_seen"`
		Context     string            `json:"context"`
	}

	if err := RejectNonCanonicalFields([]byte(`{"highest_seen":{"a":1},"context":"ok"}`), new(sample)); err != nil {
		t.Fatalf("unexpected error on canonical input: %v", err)
	}
	if err := RejectNonCanonicalFields([]byte(`{"highest_seen":{"a":1},"highest_seen":{"a":2}}`), new(sample)); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("expected ErrDuplicateKey, got %v", err)
	}
	if err := RejectNonCanonicalFields([]byte(`{"Highest_Seen":{"a":1}}`), new(sample)); !errors.Is(err, ErrCaseFoldedKey) {
		t.Fatalf("expected ErrCaseFoldedKey, got %v", err)
	}
}

func TestValidateKeys_DepthLimit(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 200) + `1` + strings.Repeat(`}`, 200)
	if err := ValidateKeys([]byte(deep), MaxNestingDepth); err == nil {
		t.Fatal("expected nesting depth limit error")
	}
}

func TestDecodeStrict_RejectsTrailingAndUnknown(t *testing.T) {
	type doc struct {
		Version int `json:"version"`
	}
	var out doc
	if err := DecodeStrict([]byte(`{"version":1}{"version":2}`), &out); !errors.Is(err, ErrTrailingTokens) {
		t.Fatalf("expected ErrTrailingTokens, got %v", err)
	}
	if err := DecodeStrict([]byte(`{"version":1,"extra":2}`), &out); err == nil {
		t.Fatal("expected unknown field error")
	}
}
