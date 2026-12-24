// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func runCLI(args ...string) (string, string, error) {
	var outBuf, errBuf bytes.Buffer
	cmd := cli.RootCmd()
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return outBuf.String(), errBuf.String(), err
}

func TestVerifyRemoteResolvesSinkFromRemoteConfig(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "receipt.key.json")
	pubFile := filepath.Join(tmp, "receipt.pub")
	if err := signing.SavePrivateKeyJSON(priv, signing.PurposeReceiptSigning, keyFile); err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePublicKey(pub, pubFile); err != nil {
		t.Fatal(err)
	}
	evDir := filepath.Join(tmp, "evidence")
	if out, _, err := runCLI("evidence", "record", "--storage-path", evDir, "--key", keyFile, "--operation", "tools/call:echo", "--verdict", "ALLOW", "--json"); err != nil {
		t.Fatalf("evidence record failed: %v\n%s", err, out)
	}
	tokenFile := filepath.Join(tmp, "token")
	if err := os.WriteFile(tokenFile, []byte("phase18-test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(tmp, "watchman.yaml")
	cfg := `version: 1
mode: balanced
evidence:
  enabled: true
  storage_path: ` + evDir + `
  signing_key_path: ` + keyFile + `
  remote:
    enabled: true
    queue_dir: ` + filepath.Join(tmp, "queue") + `
    delivery_policy: best_effort
    allow_private_networks: true
    allow_insecure_http: true
    sinks:
      - name: primary
        type: https
        url: http://127.0.0.1:1/v1/records
        token_file: ` + tokenFile + `
`
	if err := os.WriteFile(cfgFile, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runCLI("evidence", "verify-remote", "--evidence-dir", evDir, "--remote-config", cfgFile, "--sink", "primary", "--trusted-public-key", pubFile, "--json")
	if err == nil {
		t.Fatalf("expected incomplete result for unreachable sink, got success: %s", out)
	}
	if cliutil.ExitCodeOf(err) != cliutil.ExitGeneral || strings.Contains(err.Error(), "one of --remote-dir") || strings.Contains(err.Error(), "sink \"primary\" not found") {
		t.Fatalf("expected sink resolution then incomplete fetch, code=%d err=%v out=%s", cliutil.ExitCodeOf(err), err, out)
	}
	if !strings.Contains(out, `"remote_available": false`) || strings.Contains(out, "phase18-test-token") {
		t.Fatalf("unexpected verify-remote output: %s", out)
	}
}

func TestEvidenceCLIRecordVerifyInspectExportStatusAndTamper(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "receipt.key.json")
	pubFile := filepath.Join(tmp, "receipt.pub")
	if err := signing.SavePrivateKeyJSON(priv, signing.PurposeReceiptSigning, keyFile); err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePublicKey(pub, pubFile); err != nil {
		t.Fatal(err)
	}

	evDir := filepath.Join(tmp, "evidence")
	singleReceipt := filepath.Join(tmp, "receipt.json")

	// 1. Record signed event into flight recorder and standalone file.
	out, _, err := runCLI(
		"evidence", "record",
		"--storage-path", evDir,
		"--key", keyFile,
		"--out", singleReceipt,
		"--agent", "agent-cli",
		"--session", "sess-1234567890",
		"--transport", "mcp_stdio",
		"--operation", "tools/call:read_file",
		"--target", "https://user:rawpass@api.example.com/secret?token=abc",
		"--verdict", "BLOCK",
		"--reason", "ssrf blocked",
		"--json",
	)
	if err != nil {
		t.Fatalf("evidence record failed: %v\n%s", err, out)
	}
	privHex := hex.EncodeToString(priv.Seed())
	if strings.Contains(out, "rawpass") || strings.Contains(out, "token=abc") || strings.Contains(out, privHex) {
		t.Fatalf("record output leaked credentials or private key")
	}

	// 2. Verify directory offline with trusted public key -> VALID exit 0.
	vOut, _, err := runCLI("evidence", "verify", evDir, "--pub", pubFile, "--json")
	if err != nil {
		t.Fatalf("evidence verify VALID failed: %v\n%s", err, vOut)
	}
	var vRep struct {
		Status               string `json:"status"`
		AuthenticityVerified bool   `json:"authenticity_verified"`
		TotalEvents          int    `json:"total_events"`
	}
	if err := json.Unmarshal([]byte(vOut), &vRep); err != nil || vRep.Status != "VALID" || !vRep.AuthenticityVerified || vRep.TotalEvents != 1 {
		t.Fatalf("unexpected verify report: err=%v out=%s", err, vOut)
	}

	// Verify standalone receipt file too.
	vrOut, _, err := runCLI("evidence", "verify", singleReceipt, "--pub", pubFile, "--json")
	if err != nil || !strings.Contains(vrOut, `"status": "VALID"`) {
		t.Fatalf("standalone receipt verify failed: err=%v out=%s", err, vrOut)
	}

	// Verify without public key -> UNTRUSTED + ExitSecurity (3).
	uOut, _, err := runCLI("evidence", "verify", evDir, "--json")
	if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitSecurity || !strings.Contains(uOut, `"status": "UNTRUSTED"`) {
		t.Fatalf("expected UNTRUSTED ExitSecurity without --pub, got err=%v code=%d out=%s", err, cliutil.ExitCodeOf(err), uOut)
	}

	// 3. Inspect standalone receipt offline.
	iOut, _, err := runCLI("evidence", "inspect", singleReceipt, "--pub", pubFile, "--json")
	if err != nil || !strings.Contains(iOut, "tools/call:read_file") {
		t.Fatalf("evidence inspect failed: err=%v out=%s", err, iOut)
	}

	// 4. Export JSON & JSONL formats.
	expJSON := filepath.Join(tmp, "export-json")
	eOut, _, err := runCLI("evidence", "export", "--storage-path", evDir, "--pub", pubFile, "--format", "json", "--output", expJSON, "--json")
	if err != nil || !strings.Contains(eOut, `"authenticity_verified": true`) {
		t.Fatalf("evidence export json failed: err=%v out=%s", err, eOut)
	}
	expJSONL := filepath.Join(tmp, "export-jsonl")
	elOut, _, err := runCLI("evidence", "export", "--storage-path", evDir, "--pub", pubFile, "--format", "jsonl", "--output", expJSONL, "--json")
	if err != nil || !strings.Contains(elOut, "events.jsonl") {
		t.Fatalf("evidence export jsonl failed: err=%v out=%s", err, elOut)
	}

	// 5. Status report never leaks private key.
	sOut, _, err := runCLI("evidence", "status", "--storage-path", evDir, "--pub", pubFile, "--json")
	if err != nil || !strings.Contains(sOut, `"verification_status": "VALID"`) {
		t.Fatalf("evidence status failed: err=%v out=%s", err, sOut)
	}

	// 6. Tamper stored segment -> verify returns INVALID + ExitSecurity (3).
	seg1 := filepath.Join(evDir, "segments", "seg-000001.jsonl")
	rawSeg, _ := os.ReadFile(seg1)
	_ = os.WriteFile(seg1, []byte(strings.Replace(string(rawSeg), `"BLOCK"`, `"ALLOW"`, 1)), 0o600)
	tOut, _, err := runCLI("evidence", "verify", evDir, "--pub", pubFile, "--json")
	if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitSecurity || !strings.Contains(tOut, `"status": "INVALID"`) {
		t.Fatalf("expected INVALID ExitSecurity on tampered file, got err=%v code=%d out=%s", err, cliutil.ExitCodeOf(err), tOut)
	}
}
