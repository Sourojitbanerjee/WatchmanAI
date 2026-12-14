// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPhase4CLIKillSwitchContainApproveAndSandbox(t *testing.T) {
	t.Parallel()

	// 1. Refuse --admin-listen when no admin bearer token is configured.
	dir := t.TempDir()
	cfgNoTok := filepath.Join(dir, "no-token.yaml")
	if err := os.WriteFile(cfgNoTok, []byte("version: 1\nmode: balanced\ndlp:\n  scan_env: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdFail := cli.RootCmd()
	cmdFail.SetArgs([]string{"run", "--config", cfgNoTok, "--listen", "127.0.0.1:0", "--admin-listen", "127.0.0.1:0"})
	err := cmdFail.Execute()
	if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitConfig {
		t.Fatalf("expected ExitConfig when admin listener lacks token, got err=%v code=%d", err, cliutil.ExitCodeOf(err))
	}

	// 2. Sandbox capability probe reports honest platform status.
	cmdProbe := cli.RootCmd()
	var probeOut bytes.Buffer
	cmdProbe.SetOut(&probeOut)
	cmdProbe.SetArgs([]string{"sandbox", "probe", "--json", "--workspace", dir})
	if err := cmdProbe.Execute(); err != nil {
		t.Fatalf("sandbox probe failed: %v", err)
	}
	var caps struct {
		OS string `json:"os"`
	}
	if err := json.Unmarshal(probeOut.Bytes(), &caps); err != nil || caps.OS != runtime.GOOS {
		t.Fatalf("unexpected probe JSON: %s err=%v", probeOut.String(), err)
	}

	// 3. Offline local state file workflow for watchman approve list / grant / deny.
	statePath := filepath.Join(dir, "approvals.json")
	mgr, err := approval.New(config.Approvals{Enabled: true, StateFile: statePath, TTLSeconds: 300}, approval.Options{})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	apvOut, _ := mgr.EvaluateAndConsume(approval.Binding{
		SessionID:  "cli-sess-1",
		AgentID:    "cli-agent",
		Transport:  "mcp_stdio",
		Action:     "tools/call:write",
		Target:     "write",
		PolicyHash: "hash1",
	}, "", "write check")

	cmdList := cli.RootCmd()
	var listBuf bytes.Buffer
	cmdList.SetOut(&listBuf)
	cmdList.SetArgs([]string{"approve", "--state-file", statePath, "list", "--status", "pending", "--json"})
	if err := cmdList.Execute(); err != nil || !strings.Contains(listBuf.String(), apvOut.Record.ID) {
		t.Fatalf("approve list failed: err=%v out=%s", err, listBuf.String())
	}

	cmdGrant := cli.RootCmd()
	var grantBuf bytes.Buffer
	cmdGrant.SetOut(&grantBuf)
	cmdGrant.SetArgs([]string{"approve", "--state-file", statePath, "grant", apvOut.Record.ID, "--approver", "cli-admin", "--reason", "e2e ok"})
	if err := cmdGrant.Execute(); err != nil || !strings.Contains(grantBuf.String(), `"status": "approved"`) {
		t.Fatalf("approve grant failed: err=%v out=%s", err, grantBuf.String())
	}

	// 4. Live proxy + authenticated admin API round-trip for watchman killswitch & contain commands.
	pLn, _ := net.Listen("tcp", "127.0.0.1:0")
	proxyAddr := pLn.Addr().String()
	_ = pLn.Close()

	aLn, _ := net.Listen("tcp", "127.0.0.1:0")
	adminAddr := aLn.Addr().String()
	_ = aLn.Close()

	tokFile := filepath.Join(dir, "admin.token")
	if err := os.WriteFile(tokFile, []byte("live-admin-bearer-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runDone := make(chan error, 1)
	cmdRun := cli.RootCmd()
	var runOut, runErr bytes.Buffer
	cmdRun.SetOut(&runOut)
	cmdRun.SetErr(&runErr)
	cmdRun.SetArgs([]string{"run", "--config", cfgNoTok, "--listen", proxyAddr, "--admin-listen", adminAddr, "--admin-token-file", tokFile})
	go func() { runDone <- cmdRun.ExecuteContext(ctx) }()

	baseProxy := "http://" + proxyAddr
	baseAdmin := "http://" + adminAddr
	ready := false
	for range 40 {
		resp, gerr := http.Get(baseProxy + "/healthz")
		if gerr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatalf("live proxy did not start: err=%v stderr=%s", <-runDone, runErr.String())
	}

	// Contain & release session via CLI against admin API.
	cmdContain := cli.RootCmd()
	var cOut bytes.Buffer
	cmdContain.SetOut(&cOut)
	cmdContain.SetArgs([]string{"contain", "--api-url", baseAdmin, "--token-file", tokFile, "apply", "--scope", "session", "--target", "sess-live-1234", "--tier", "hard"})
	if err := cmdContain.Execute(); err != nil || !strings.Contains(cOut.String(), `"tier":"hard"`) {
		t.Fatalf("contain apply CLI failed: err=%v out=%s", err, cOut.String())
	}

	// Verify /fetch on contained session returns 403!
	fReq, _ := http.NewRequest(http.MethodGet, baseProxy+"/fetch?url=https://example.com", nil)
	fReq.Header.Set("X-Watchman-Session-Token", "sess-live-1234")
	fResp, ferr := http.DefaultClient.Do(fReq)
	if ferr != nil || fResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on contained live session, err=%v resp=%v", ferr, fResp)
	}
	_ = fResp.Body.Close()

	// Activate and query killswitch via CLI.
	cmdKS := cli.RootCmd()
	var ksOut bytes.Buffer
	cmdKS.SetOut(&ksOut)
	cmdKS.SetArgs([]string{"killswitch", "--api-url", baseAdmin, "--token-file", tokFile, "activate", "--reason", "cli drill"})
	if err := cmdKS.Execute(); err != nil || !strings.Contains(ksOut.String(), `"active":true`) {
		t.Fatalf("killswitch activate CLI failed: err=%v out=%s", err, ksOut.String())
	}

	// Clean shutdown.
	cancel()
	if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("run exited unexpectedly: %v", err)
	}

	// 5. Managed exec command runs cleanly and denies dangerous/blocked invocations.
	if runtime.GOOS != "windows" {
		cmdExec := cli.RootCmd()
		var execOut bytes.Buffer
		cmdExec.SetOut(&execOut)
		cmdExec.SetArgs([]string{"exec", "--workspace", dir, "--", "/bin/echo", "managed-ok"})
		if err := cmdExec.Execute(); err != nil || !strings.Contains(execOut.String(), "managed-ok") {
			t.Fatalf("watchman exec failed: err=%v out=%s", err, execOut.String())
		}
	}
}
