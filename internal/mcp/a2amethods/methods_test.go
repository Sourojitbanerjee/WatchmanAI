// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package a2amethods_test

import (
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/a2amethods"
)

func TestKnownReturnsDefensiveCopy(t *testing.T) {
	known := a2amethods.Known()
	if len(known) == 0 {
		t.Fatal("expected non-empty A2A method set")
	}
	for _, want := range []string{"SendMessage", "message/send", "tasks/get", "tasks/list"} {
		if !known[want] {
			t.Fatalf("missing expected A2A method %q", want)
		}
	}

	known["SendMessage"] = false
	known["mutated/method"] = true

	fresh := a2amethods.Known()
	if !fresh["SendMessage"] {
		t.Fatal("mutating Known() copy affected internal map")
	}
	if fresh["mutated/method"] {
		t.Fatal("adding key to Known() copy leaked into internal map")
	}
}

func TestCanonicalAndIs(t *testing.T) {
	tests := []struct {
		input string
		want  string
		ok    bool
	}{
		{input: "SendMessage", want: "SendMessage", ok: true},
		{input: " sendmessage ", want: "SendMessage", ok: true},
		{input: "MESSAGE/SEND", want: "message/send", ok: true},
		{input: "Tasks/PushNotificationConfig/Set", want: "tasks/pushNotificationConfig/set", ok: true},
		{input: "tools/call", want: "", ok: false},
		{input: "", want: "", ok: false},
	}

	for _, tc := range tests {
		got, ok := a2amethods.Canonical(tc.input)
		if ok != tc.ok || got != tc.want {
			t.Errorf("Canonical(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.want, tc.ok)
		}
		if gotIs := a2amethods.Is(tc.input); gotIs != tc.ok {
			t.Errorf("Is(%q) = %v, want %v", tc.input, gotIs, tc.ok)
		}
	}
}
