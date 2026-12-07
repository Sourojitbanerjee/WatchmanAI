// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"testing"
	"time"
)

func FuzzSessionStore(f *testing.F) {
	f.Add("sess-abc-123", "alice", "2026-07-28")
	f.Add("", "bob", "")
	f.Add("bad\x00id", "eve", "v1")

	f.Fuzz(func(t *testing.T, id, caller, proto string) {
		st := NewStore(StoreOptions{MaxSessions: 8, TTL: time.Minute})
		s, err := st.GetOrCreate(id)
		if err != nil {
			return
		}
		now := time.Now()
		_ = s.MarkInitializeStarted(caller, proto, now)
		s.CompleteInitialize(proto, "up-1", now)
		s.BindTools([]string{"read_file"})
		_ = s.ValidateAccess(caller, true, now)
		_, _ = s.CheckBoundTool("read_file")
		_, _, _ = s.RecordSignal(SignalBlock, 3.0)
	})
}
