// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package approval_test

import (
	"encoding/hex"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
)

// FuzzApprovalBindingDigest fuzzes canonical payload and binding digest inputs.
// It checks determinism, fixed digest length and absence of panics.
func FuzzApprovalBindingDigest(f *testing.F) {
	f.Add([]byte(`{"cmd":"ls"}`), "sess", "agent", "mcp_stdio", "tools/call:x", "target", "hash")
	f.Add([]byte(`{"cmd":"ls","x":1}`), "", "", "", "", "", "")
	f.Add([]byte("not-json"), "s", "a", "t", "x", "y", "p")

	f.Fuzz(func(t *testing.T, payload []byte, sess, agent, transport, action, target, policy string) {
		d1 := approval.CanonicalPayloadDigest(payload)
		d2 := approval.CanonicalPayloadDigest(payload)
		if d1 != d2 {
			t.Fatalf("CanonicalPayloadDigest is not deterministic")
		}
		if len(payload) > 0 && d1 != "" {
			if len(d1) != 64 {
				t.Fatalf("digest length = %d, want 64", len(d1))
			}
			if _, err := hex.DecodeString(d1); err != nil {
				t.Fatalf("digest is not hex: %v", err)
			}
		}
		b := approval.Binding{
			SessionID:  sess,
			AgentID:    agent,
			Transport:  transport,
			Action:     action,
			Target:     target,
			ArgsDigest: d1,
			PolicyHash: policy,
		}
		x := approval.ComputeBindingDigest(b, true)
		y := approval.ComputeBindingDigest(b, true)
		if x != y || len(x) != 64 {
			t.Fatalf("binding digest unstable or wrong length: %q %q", x, y)
		}
		if _, err := hex.DecodeString(x); err != nil {
			t.Fatalf("binding digest is not hex: %v", err)
		}
		_ = approval.ComputeBindingDigest(b, false)
	})
}
