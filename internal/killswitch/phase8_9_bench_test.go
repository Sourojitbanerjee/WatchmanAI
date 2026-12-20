// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package killswitch

import "testing"

func BenchmarkConnRegistryRegisterBoundedUnregister(b *testing.B) {
	reg := NewConnRegistryWithLimits(4096, 4096)
	noop := func() {}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id, err := reg.RegisterBounded("sess-bench", "agent-bench", noop)
		if err != nil {
			b.Fatal(err)
		}
		reg.Unregister(id)
	}
}
