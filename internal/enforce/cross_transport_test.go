// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	gobwasutil "github.com/gobwas/ws/wsutil"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/containment"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/proxy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func TestCrossTransportContainmentKillSwitchAndApprovalIntegration(t *testing.T) {
	t.Parallel()

	// Upstream HTTP + WebSocket target.
	upHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wsUpgrade := strings.ToLower(r.Header.Get("Upgrade")); wsUpgrade == "websocket" {
			conn, _, _, err := ws.UpgradeHTTP(r, w)
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					msg, op, err := gobwasutil.ReadClientData(conn)
					if err != nil {
						return
					}
					_ = gobwasutil.WriteServerMessage(conn, op, append([]byte("pong:"), msg...))
				}
			}()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"clean"}]}}`))
	}))
	defer upHTTP.Close()

	upParsed, _ := url.Parse(upHTTP.URL)
	upHostPort := upParsed.Host

	cfg := config.Defaults()
	cfg.Mode = config.ModeBalanced
	cfg.TrustedDomains = []string{"up.fixture"}
	cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
	cfg.DNS.HostOverrides = map[string][]string{"up.fixture": {"127.0.0.1"}}
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.DefaultAction = config.ActionAllow
	cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{
		{Tool: "^deploy$", Action: config.ActionAsk, Reason: "production deploy requires approval"},
	}
	cfg.DLP.ScanEnv = false
	cfg.KillSwitch.APIToken = "cross-transport-admin-secret"

	upPort := strings.Split(upHostPort, ":")[1]
	targetHTTPURL := "http://up.fixture:" + upPort + "/"
	targetWSURL := "ws://up.fixture:" + upPort + "/socket"

	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatalf("scanner.New: %v", err)
	}
	defer sc.Close()

	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		t.Fatalf("enforce.New: %v", err)
	}

	netProxy, err := proxy.New(cfg, sc, nil, proxy.WithEngine(eng))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	proxySrv := httptest.NewServer(netProxy)
	defer proxySrv.Close()

	mcpIns, err := mcp.NewInspector(cfg, sc, nil, nil)
	if err != nil {
		t.Fatalf("mcp.NewInspector: %v", err)
	}
	mcpIns.Adapter = eng
	upScan := sc.Scan(t.Context(), targetHTTPURL)
	if !upScan.Allowed {
		t.Fatalf("expected targetHTTPURL scan allowed, got %+v", upScan)
	}
	upSnap, hasUpSnap := proxy.SnapshotFromResult(targetHTTPURL, upScan)
	var upSnapPtr *scanner.DialScanSnapshot
	if hasUpSnap {
		upSnapPtr = &upSnap
	}
	mcpHandler, err := mcp.NewHTTPHandler(mcp.HTTPOptions{
		UpstreamURL:  targetHTTPURL,
		DialContext:  proxy.SafeDialContext(sc, 5*time.Second, upSnapPtr),
		ConnRegistry: eng.ConnRegistry(),
	}, mcpIns, eng.Sessions)
	if err != nil {
		t.Fatalf("mcp.NewHTTPHandler: %v", err)
	}
	mcpSrv := httptest.NewServer(mcpHandler)
	defer mcpSrv.Close()

	adminSrv := httptest.NewServer(enforce.NewAdminHandler(eng))
	defer adminSrv.Close()

	// 1. Baseline: clean MCP request for session "sess-x-123456" succeeds, and "deploy" triggers REQUIRE_APPROVAL.
	postMCP := func(sessID, agentID, apvID, payload string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, mcpSrv.URL, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", sessID)
		req.Header.Set(config.WatchmanAgentHeader, agentID)
		if apvID != "" {
			req.Header.Set("X-Watchman-Approval-ID", apvID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("postMCP: %v", err)
		}
		return resp
	}

	callDeploy := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"prod"}}}`
	respAsk := postMCP("sess-x-123456", "agent-alpha", "", callDeploy)
	bodyAsk, _ := io.ReadAll(respAsk.Body)
	_ = respAsk.Body.Close()
	if respAsk.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 REQUIRE_APPROVAL on unapproved deploy, got %d body=%s", respAsk.StatusCode, string(bodyAsk))
	}
	apvID := respAsk.Header.Get("X-Watchman-Approval-ID")
	if apvID == "" {
		t.Fatalf("expected X-Watchman-Approval-ID header on 403 approval_required response, headers=%+v", respAsk.Header)
	}

	// Approve single-use request via Admin API.
	grantReq, _ := http.NewRequest(http.MethodPost, adminSrv.URL+"/api/v1/approvals/"+apvID+"/approve",
		strings.NewReader(`{"approver":"lead-sec","reason":"verified deploy"}`))
	grantReq.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
	grantResp, gerr := http.DefaultClient.Do(grantReq)
	if gerr != nil || grantResp.StatusCode != http.StatusOK {
		t.Fatalf("admin approve failed: err=%v resp=%v", gerr, grantResp)
	}
	_ = grantResp.Body.Close()

	// Different args cannot steal the approval!
	callDifferent := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"prod","extra":"cmd"}}}`
	respSub := postMCP("sess-x-123456", "agent-alpha", apvID, callDifferent)
	_ = respSub.Body.Close()
	if respSub.StatusCode != http.StatusForbidden {
		t.Fatalf("expected substituted args rejected with 403, got %d", respSub.StatusCode)
	}

	// Exact retry succeeds ONCE!
	respApproved := postMCP("sess-x-123456", "agent-alpha", apvID, callDeploy)
	_ = respApproved.Body.Close()
	if respApproved.StatusCode != http.StatusOK {
		t.Fatalf("expected approved deploy retry to succeed (200), got %d", respApproved.StatusCode)
	}

	// Replaying apvID fails closed!
	respReplay := postMCP("sess-x-123456", "agent-alpha", apvID, callDeploy)
	_ = respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusForbidden {
		t.Fatalf("expected replay of single-use approval blocked (403), got %d", respReplay.StatusCode)
	}

	// 2. Contain session "sess-x-123456": CANNOT bypass via HTTP /fetch OR Forward HTTP OR MCP stdio!
	if _, err := eng.Containment.ContainSession("sess-x-123456", containment.TierSoft, "ops", "cross-transport check", time.Minute); err != nil {
		t.Fatalf("ContainSession: %v", err)
	}

	// HTTP /fetch using sess-x-123456 MUST be blocked!
	fetchReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/fetch?url="+url.QueryEscape(targetHTTPURL), nil)
	fetchReq.Header.Set("X-Watchman-Session-Token", "sess-x-123456")
	fetchReq.Header.Set(config.WatchmanAgentHeader, "agent-alpha")
	fetchResp, _ := http.DefaultClient.Do(fetchReq)
	_ = fetchResp.Body.Close()
	if fetchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("contained session MUST be blocked across HTTP /fetch, got %d", fetchResp.StatusCode)
	}

	// MCP stdio on the SAME contained session MUST ALSO be blocked!
	var stdioOut bytes.Buffer
	srvInR, srvInW := io.Pipe()
	srvOutR, srvOutW := io.Pipe()
	go func() {
		defer srvOutW.Close()
		_, _ = io.Copy(io.Discard, srvInR)
	}()
	_ = mcp.RunStdioProxy(
		t.Context(),
		strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"k":"v"}}}`+"\n"),
		&stdioOut,
		srvInW,
		srvOutR,
		io.Discard,
		mcp.ProxyOptions{
			Inspector:    mcpIns,
			Sessions:     eng.Sessions,
			SessionID:    "sess-x-123456",
			AgentID:      "agent-alpha",
			ConnRegistry: eng.ConnRegistry(),
		},
	)
	if !strings.Contains(stdioOut.String(), `"error"`) || !strings.Contains(stdioOut.String(), "session_contained") {
		t.Fatalf("expected contained session blocked over MCP stdio, got:\n%s", stdioOut.String())
	}

	// Unrelated session "sess-clean-999999" stays unaffected!
	cleanFetch, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/fetch?url="+url.QueryEscape(targetHTTPURL), nil)
	cleanFetch.Header.Set("X-Watchman-Session-Token", "sess-clean-999999")
	cleanFetch.Header.Set(config.WatchmanAgentHeader, "agent-beta")
	cleanResp, _ := http.DefaultClient.Do(cleanFetch)
	_ = cleanResp.Body.Close()
	if cleanResp.StatusCode != http.StatusOK {
		t.Fatalf("unrelated clean session should pass /fetch (200), got %d", cleanResp.StatusCode)
	}

	// 3. Per-agent kill switch via Admin API terminates an ACTIVE open WebSocket relay for agent-beta!
	proxyParsed, _ := url.Parse(proxySrv.URL)
	proxyAddr := proxyParsed.Host
	dialer := ws.Dialer{
		Header: ws.HandshakeHeaderHTTP{
			config.WatchmanAgentHeader: {"agent-beta"},
		},
		NetDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, proxyAddr)
		},
	}
	wsConn, _, _, err := dialer.Dial(t.Context(), targetWSURL)
	if err != nil {
		t.Fatalf("WebSocket dial for agent-beta failed: %v", err)
	}
	defer wsConn.Close()
	if err := gobwasutil.WriteClientText(wsConn, []byte("hello")); err != nil {
		t.Fatalf("WriteClientText: %v", err)
	}
	if _, err := gobwasutil.ReadServerText(wsConn); err != nil {
		t.Fatalf("ReadServerText before kill: %v", err)
	}
	_ = targetWSURL

	killReq, _ := http.NewRequest(http.MethodPost, adminSrv.URL+"/api/v1/killswitch",
		strings.NewReader(`{"active":true,"scope":"agent","target":"agent-beta","reason":"compromised"}`))
	killReq.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
	killResp, kerr := http.DefaultClient.Do(killReq)
	if kerr != nil || killResp.StatusCode != http.StatusOK {
		t.Fatalf("agent kill request failed: err=%v resp=%v", kerr, killResp)
	}
	var killBody struct {
		Closed int `json:"closed_connections"`
	}
	_ = json.NewDecoder(killResp.Body).Decode(&killBody)
	_ = killResp.Body.Close()
	if killBody.Closed < 1 {
		t.Fatalf("expected active agent-beta WebSocket closed count >= 1, got %+v", killBody)
	}

	// Open WS socket fails immediately after kill switch teardown, AND new /fetch with new session ID stays blocked!
	_ = gobwasutil.WriteClientText(wsConn, []byte("after-kill"))
	if _, err := gobwasutil.ReadServerText(wsConn); err == nil {
		t.Fatal("expected active WebSocket to be closed after agent kill switch")
	}

	newSessFetch, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/fetch?url="+url.QueryEscape(targetHTTPURL), nil)
	newSessFetch.Header.Set("X-Watchman-Session-Token", "brand-new-session-id")
	newSessFetch.Header.Set(config.WatchmanAgentHeader, "agent-beta")
	newSessResp, _ := http.DefaultClient.Do(newSessFetch)
	_ = newSessResp.Body.Close()
	if newSessResp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent kill switch must block new sessions for agent-beta across transports, got %d", newSessResp.StatusCode)
	}
}
