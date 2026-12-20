// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

func BenchmarkMCPInspectorClean(b *testing.B) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	b.Cleanup(sc.Close)
	ins, err := NewInspector(cfg, sc, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	st := session.NewStore(session.StoreOptions{MaxSessions: 64})
	sess, err := st.GetOrCreate("sess-mcp-bench")
	if err != nil {
		b.Fatal(err)
	}
	reqMsg := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello world"}}}`)
	respMsg := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello world"}]}}`)

	b.Run("InspectRequest", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			dec, _, _ := ins.InspectRequest(context.Background(), sess, reqMsg, "mcp_http")
			if !dec.Allowed {
				b.Fatalf("unexpected block: dec=%+v", dec)
			}
		}
	})
	b.Run("InspectResponse", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			dec, _ := ins.InspectResponse(context.Background(), sess, respMsg, nil, "mcp_http")
			if !dec.Allowed {
				b.Fatalf("unexpected block: %+v", dec)
			}
		}
	})
}
