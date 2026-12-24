// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
)

// TestPhase16T06ConcurrentHotReloadDuringInFlightMCPRequests runs repeated
// hot reloads concurrently with in-flight InspectRequest/InspectResponse calls.
// Race instrumentation is the primary acceptance check; final policy state and
// per-call decision validity are asserted as well.
func TestPhase16T06ConcurrentHotReloadDuringInFlightMCPRequests(t *testing.T) {
	t.Parallel()

	ins, _ := newTestInspector(t, func(cfg *config.Config) {
		cfg.MCPToolPolicy.Enabled = true
		cfg.MCPToolPolicy.DefaultAction = config.ActionAllow
		cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{{Tool: "shell", Action: config.ActionBlock}}
	})
	requests := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"cmd":"echo hi"}}}`),
		[]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"calc","arguments":{"expr":"1+1"}}}`),
	}
	responses := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"safe output"}]}}`),
	}

	allow := config.Defaults()
	allow.DLP.ScanEnv = false
	allow.MCPToolPolicy.Enabled = true
	allow.MCPToolPolicy.DefaultAction = config.ActionAllow
	allow.MCPToolPolicy.Rules = []config.ToolPolicyRule{{Tool: "shell", Action: config.ActionBlock}}
	block := allow.Clone()
	block.MCPToolPolicy.Rules = []config.ToolPolicyRule{{Tool: "calc", Action: config.ActionBlock}}

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				if dec, _, _ := ins.InspectRequest(context.Background(), nil, requests[(g+i)%len(requests)], "mcp_request"); dec.PolicyHash == "" && dec.Summary == "" {
					t.Errorf("in-flight request returned empty decision")
					return
				}
				if dec, _ := ins.InspectResponse(context.Background(), nil, responses[0], nil, "mcp_request"); dec.PolicyHash == "" && dec.Summary == "" {
					t.Errorf("in-flight response returned empty decision")
					return
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 120; i++ {
			next := allow
			if i%2 == 1 {
				next = block
			}
			if err := ins.UpdateConfig(next.Clone()); err != nil {
				t.Errorf("concurrent UpdateConfig: %v", err)
				return
			}
		}
	}()
	wg.Wait()

	if err := ins.UpdateConfig(block.Clone()); err != nil {
		t.Fatalf("final UpdateConfig: %v", err)
	}
	if got := ins.toolPolicy().Evaluate("calc", nil); got.Action != config.ActionBlock {
		t.Fatalf("final hot reload policy not applied: %+v", got)
	}
}

func TestPhase16T13MCPHTTPHandlerBlocksMetadataUpstream(t *testing.T) {
	t.Parallel()
	ins, _ := newTestInspector(t, nil)
	h, err := NewHTTPHandler(HTTPOptions{
		UpstreamURL:    "http://169.254.169.254/latest/meta-data/",
		RequestTimeout: 500 * time.Millisecond,
	}, ins, nil)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	start := time.Now()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("metadata upstream status=%d body=%s, want 502", rec.Code, rec.Body.String())
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("metadata upstream attempt was not rejected promptly: %v", elapsed)
	}
}

func TestPhase16T08MCPHTTPActiveSSEStopsOnKillSwitchWithEvidence(t *testing.T) {
	t.Parallel()

	const sessID = "sess-mcp-kill-01"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, `data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}]}}`+"\n\n")
		if fl != nil {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer up.Close()

	ins, _ := newTestInspector(t, nil)
	rec := &bridgeEvidenceRecorder{}
	ins.Evidence = rec
	reg := killswitch.NewConnRegistry()
	h, err := NewHTTPHandler(HTTPOptions{
		UpstreamURL:  up.URL,
		DialContext:  (&net.Dialer{}).DialContext,
		ConnRegistry: reg,
	}, ins, nil)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"calc","arguments":{}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sessID)
	req.Header.Set("X-Watchman-Session-Token", sessID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST MCP SSE: %v", err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first, err := br.ReadString('\n')
	if err != nil || !strings.Contains(first, `"hello"`) {
		t.Fatalf("first MCP SSE event=%q err=%v", first, err)
	}
	if blank, err := br.ReadString('\n'); err != nil || strings.TrimSpace(blank) != "" {
		t.Fatalf("expected MCP SSE event terminator, got %q err=%v", blank, err)
	}

	if closed := reg.CloseMatching(false, sessID, ""); closed < 1 {
		t.Fatalf("CloseMatching closed=%d, want >=1 active MCP SSE handle", closed)
	}
	readDone := make(chan error, 1)
	go func() {
		_, rerr := br.ReadString('\n')
		readDone <- rerr
	}()
	select {
	case rerr := <-readDone:
		if rerr == nil {
			t.Fatal("active MCP HTTP SSE stream remained readable after kill switch close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active MCP HTTP SSE stream did not stop promptly")
	}

	deadline := time.Now().Add(2 * time.Second)
	found := false
	for time.Now().Before(deadline) {
		for _, e := range rec.snapshot() {
			if e.EventType == "mcp_sse_cancelled" && e.Decision.Metadata["stream_cancelled"] == "true" && e.Decision.Metadata["partial_forwarded"] == "true" {
				found = true
			}
		}
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		t.Fatalf("missing MCP SSE cancellation evidence: %+v", rec.snapshot())
	}
	_ = decision.Allow("mcp_http_sse", "test")
}
