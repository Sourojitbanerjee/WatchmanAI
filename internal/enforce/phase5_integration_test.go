// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func setupPhase5TestEngine(t *testing.T, modify func(*config.Config)) (*Engine, string, ed25519.PublicKey, string, *bytes.Buffer) {
	t.Helper()
	tmp := t.TempDir()
	evDir := filepath.Join(tmp, "evidence")
	privPath := filepath.Join(tmp, "receipt.key")
	pubPath := filepath.Join(tmp, "receipt.pub")

	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := signing.SavePrivateKeyJSON(priv, signing.PurposeReceiptSigning, privPath); err != nil {
		t.Fatalf("SavePrivateKeyJSON: %v", err)
	}
	if err := signing.SavePublicKeyHexFromPrivateKey(priv, pubPath, 0o600); err != nil {
		t.Fatalf("SavePublicKeyHexFromPrivateKey: %v", err)
	}

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.Approvals.Enabled = true
	cfg.Approvals.TTLSeconds = 300
	cfg.Containment.Enabled = true
	// KillSwitch.Enabled=true engages config kill-switch immediately; leave false so API/agent kill switch can be toggled dynamically.
	cfg.KillSwitch.Enabled = false

	evTrue := true
	cfg.Evidence.Enabled = &evTrue
	cfg.Evidence.StoragePath = evDir
	cfg.Evidence.SigningKeyPath = privPath
	cfg.Evidence.PublicKeyPath = pubPath
	cfg.Evidence.RecordingPolicy = config.EvidenceRecordingAll
	cfg.Evidence.FailPolicy = config.EvidenceFailClosed
	cfg.Evidence.FsyncPolicy = config.EvidenceFsyncEveryEntry
	if modify != nil {
		modify(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatalf("scanner.New: %v", err)
	}
	t.Cleanup(sc.Close)

	var auditBuf bytes.Buffer
	al, err := audit.New(audit.Options{Format: "json", Stream: &auditBuf, IncludeAllowed: true, IncludeBlocked: true})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	eng, err := New(cfg, Options{Audit: al, Scanner: sc})
	if err != nil {
		t.Fatalf("enforce.New: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	return eng, evDir, pub, signing.EncodePrivateKey(priv), &auditBuf
}

func TestPhase5ApprovalKillSwitchContainmentEvidenceLifecycle(t *testing.T) {
	t.Parallel()

	eng, evDir, pub, rawPrivHex, auditBuf := setupPhase5TestEngine(t, nil)
	ctx := decision.WithActionContext(context.Background(), decision.ActionContext{
		SessionID:  "sess-p5-lifecycle",
		AgentID:    "agent-p5",
		Transport:  "mcp_stdio",
		Action:     "tools/call:shell_exec",
		Target:     "shell_exec",
		ArgsDigest: "sha256:" + strings.Repeat("1", 64),
	})

	// 1. Approval lifecycle: REQUIRE_APPROVAL -> Grant -> Consume.
	reqDec, err := eng.Apply(ctx, decision.RequireApproval("mcp_stdio", "mcp_tool_policy", "operator approval needed for shell_exec"))
	if err != nil {
		t.Fatalf("Apply REQUIRE_APPROVAL: %v", err)
	}
	if reqDec.Allowed || reqDec.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("expected REQUIRE_APPROVAL, got %+v", reqDec)
	}
	apID := reqDec.Metadata[decision.MetaApprovalID]
	if apID == "" {
		t.Fatalf("expected non-empty approval ID metadata")
	}
	if _, err := eng.Approvals.Grant(apID, "security-admin", "verified safe task"); err != nil {
		t.Fatalf("Approvals.Grant: %v", err)
	}
	consumeCtx := decision.WithActionContext(context.Background(), decision.ActionContext{
		SessionID:  "sess-p5-lifecycle",
		AgentID:    "agent-p5",
		Transport:  "mcp_stdio",
		Action:     "tools/call:shell_exec",
		Target:     "shell_exec",
		ArgsDigest: "sha256:" + strings.Repeat("1", 64),
		ApprovalID: apID,
	})
	approvedDec, err := eng.Apply(consumeCtx, decision.RequireApproval("mcp_stdio", "mcp_tool_policy", "operator approval needed for shell_exec"))
	if err != nil {
		t.Fatalf("Apply consume approval: %v", err)
	}
	if !approvedDec.Allowed || approvedDec.Verdict != decision.VerdictAllow {
		t.Fatalf("expected ALLOW after grant, got %+v", approvedDec)
	}

	// 2. Containment lifecycle: ContainSession -> ReleaseSession.
	if _, err := eng.Containment.ContainSession("sess-p5-lifecycle", config.AirlockTierHard, "secops", "anomalous spike", time.Minute); err != nil {
		t.Fatalf("ContainSession: %v", err)
	}
	if !eng.Containment.ReleaseSession("sess-p5-lifecycle", "secops", "investigation complete") {
		t.Fatalf("expected ReleaseSession to release active containment")
	}

	// 3. Kill-switch lifecycle: SetAPI(true) -> SetAPI(false) -> KillAgent -> ReleaseAgent.
	_ = eng.KillSwitch.SetAPI(true, "secops", "emergency drill")
	_ = eng.KillSwitch.SetAPI(false, "secops", "drill complete")
	if _, err := eng.KillSwitch.KillAgent("agent-p5", "secops", "rogue loop"); err != nil {
		t.Fatalf("KillAgent: %v", err)
	}
	if !eng.KillSwitch.ReleaseAgent("agent-p5", "secops", "recovered") {
		t.Fatalf("expected ReleaseAgent true")
	}

	// 4. Redaction guarantee: record an event containing synthetic secrets & credentials in URL/Reason.
	secretToken := "sk-ant-api03-1234567890abcdefghijklmnop"
	bearerCred := "Bearer top-secret-agent-credential"
	leakyDecision := decision.Block("fetch", "dlp", blockreason.DLPMatch,
		"blocked "+bearerCred+" key="+secretToken,
		finding.Finding{
			ID:       "f-dlp-1",
			Scanner:  scanner.ScannerDLP,
			RuleID:   "anthropic_key",
			Category: finding.CategoryDLP,
			Severity: config.SeverityCritical,
			Action:   config.ActionBlock,
			Location: "https://user:supersecretpass@api.example.com/v1?api_key=" + secretToken,
			Reason:   "matched secret " + secretToken,
		},
	)
	if err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
		EventType: "fetch_blocked",
		Operation: "GET",
		Target:    "https://user:supersecretpass@api.example.com/v1?token=secret123",
		Outcome:   "blocked",
		Decision:  leakyDecision,
	}); err != nil {
		t.Fatalf("RecordDecision leaky: %v", err)
	}

	if err := eng.Close(); err != nil {
		t.Fatalf("eng.Close: %v", err)
	}
	if strings.Contains(auditBuf.String(), "evidence_persist_error") {
		t.Fatalf("unexpected evidence_persist_error during lifecycle: %s", auditBuf.String())
	}

	// Offline independent verification.
	res, err := evidence.VerifyPath(evDir, evidence.VerifyOptions{
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		RequireSignature:  true,
		StrictPermissions: true,
	})
	if err != nil {
		t.Fatalf("VerifyPath error: %v", err)
	}
	if res.Status != evidence.StatusValid {
		t.Fatalf("expected VALID evidence, got %s: %s (anomalies=%+v)", res.Status, res.Summary, res.Anomalies)
	}
	if !res.ChainIntact || !res.AuthenticityVerified || res.InvalidEvents != 0 || res.ChainBreaks != 0 {
		t.Fatalf("unexpected verification flags: %+v", res)
	}
	if res.TotalEvents != 10 {
		t.Fatalf("expected 10 recorded lifecycle+decision events, got %d", res.TotalEvents)
	}

	// Export JSON & JSONL and verify report counts + secret redaction across every output file.
	exportDir := filepath.Join(t.TempDir(), "export")
	repJSON, filesJSON, err := evidence.Export(evDir, evidence.ExportOptions{
		Verify: evidence.VerifyOptions{
			TrustedPublicKeys: []ed25519.PublicKey{pub},
			RequireSignature:  true,
		},
		Format:     evidence.ExportFormatJSON,
		OutputPath: filepath.Join(exportDir, "report.json"),
	})
	if err != nil {
		t.Fatalf("Export JSON: %v", err)
	}
	if repJSON.VerificationStatus != evidence.StatusValid || !repJSON.AuthenticityVerified {
		t.Fatalf("unexpected JSON export verification: %+v", repJSON)
	}
	if repJSON.ApprovalRequiredActions == 0 || repJSON.ContainmentEvents == 0 || repJSON.KillSwitchEvents == 0 || repJSON.BlockedActions == 0 {
		t.Fatalf("expected nonzero counters across approvals/containment/killswitch/blocked: %+v", repJSON)
	}
	_, filesJSONL, err := evidence.Export(evDir, evidence.ExportOptions{
		Verify: evidence.VerifyOptions{
			TrustedPublicKeys: []ed25519.PublicKey{pub},
			RequireSignature:  true,
		},
		Format:     evidence.ExportFormatJSONL,
		OutputPath: filepath.Join(exportDir, "jsonl"),
	})
	if err != nil {
		t.Fatalf("Export JSONL: %v", err)
	}

	checkFiles := append([]string{}, filesJSON...)
	checkFiles = append(checkFiles, filesJSONL...)
	forbiddenSecrets := []string{secretToken, "top-secret-agent-credential", "supersecretpass", "secret123", rawPrivHex}
	for _, fp := range checkFiles {
		data, err := os.ReadFile(fp)
		if err != nil {
			t.Fatalf("read exported file %s: %v", fp, err)
		}
		for _, sec := range forbiddenSecrets {
			if sec != "" && strings.Contains(string(data), sec) {
				t.Fatalf("exported artifact %s leaked secret substring %q", fp, sec)
			}
		}
	}

	// Confirm the exported JSON parses cleanly back into an ExportReport.
	rawExport, err := os.ReadFile(filesJSON[0])
	if err != nil {
		t.Fatalf("read JSON report: %v", err)
	}
	var decoded evidence.ExportReport
	if err := json.Unmarshal(rawExport, &decoded); err != nil {
		t.Fatalf("unmarshal ExportReport: %v", err)
	}
	if decoded.TotalEvents != res.TotalEvents {
		t.Fatalf("export TotalEvents=%d != verify TotalEvents=%d", decoded.TotalEvents, res.TotalEvents)
	}
}

func TestPhase5RecordingPoliciesAndFailPolicy(t *testing.T) {
	t.Parallel()

	t.Run("recording_policy=blocks_only", func(t *testing.T) {
		t.Parallel()
		eng, evDir, pub, _, _ := setupPhase5TestEngine(t, func(c *config.Config) {
			c.Evidence.RecordingPolicy = config.EvidenceRecordingBlocksOnly
		})
		_ = eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "req_allow",
			Operation: "GET",
			Target:    "https://example.com",
			Decision:  decision.Allow("fetch", "scanner"),
		})
		_ = eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "req_warn",
			Operation: "GET",
			Target:    "https://example.com",
			Decision:  decision.Warn("fetch", "dlp", blockreason.DLPMatch, "warn only"),
		})
		_ = eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "req_block",
			Operation: "GET",
			Target:    "http://169.254.169.254/latest/meta-data/",
			Decision:  decision.Block("fetch", scanner.ScannerSSRFMetadata, blockreason.SSRFMetadata, "metadata blocked"),
		})
		_ = eng.Close()

		res, err := evidence.VerifyPath(evDir, evidence.VerifyOptions{
			TrustedPublicKeys: []ed25519.PublicKey{pub},
			RequireSignature:  true,
		})
		if err != nil || res.Status != evidence.StatusValid {
			t.Fatalf("VerifyPath failed: err=%v res=%+v", err, res)
		}
		if res.TotalEvents != 1 || res.Events[0].Receipt.Verdict != decision.VerdictBlock {
			t.Fatalf("expected 1 BLOCK receipt under blocks_only, got %d (%+v)", res.TotalEvents, res.Events)
		}
	})

	t.Run("recording_policy=security_events", func(t *testing.T) {
		t.Parallel()
		eng, evDir, pub, _, _ := setupPhase5TestEngine(t, func(c *config.Config) {
			c.Evidence.RecordingPolicy = config.EvidenceRecordingSecurityEvents
		})
		_ = eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "req_allow",
			Operation: "GET",
			Target:    "https://example.com",
			Decision:  decision.Allow("fetch", "scanner"),
		})
		_ = eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "req_warn",
			Operation: "GET",
			Target:    "https://example.com",
			Decision:  decision.Warn("fetch", "dlp", blockreason.DLPMatch, "warn event"),
		})
		_ = eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "req_block",
			Operation: "GET",
			Target:    "http://169.254.169.254/latest/meta-data/",
			Decision:  decision.Block("fetch", scanner.ScannerSSRFMetadata, blockreason.SSRFMetadata, "metadata blocked"),
		})
		_ = eng.Close()

		res, err := evidence.VerifyPath(evDir, evidence.VerifyOptions{
			TrustedPublicKeys: []ed25519.PublicKey{pub},
			RequireSignature:  true,
		})
		if err != nil || res.Status != evidence.StatusValid {
			t.Fatalf("VerifyPath failed: err=%v res=%+v", err, res)
		}
		if res.TotalEvents != 2 {
			t.Fatalf("expected 2 non-ALLOW receipts under security_events, got %d", res.TotalEvents)
		}
	})

	t.Run("default_fail_policy_blocks_evidence_failure", func(t *testing.T) {
		t.Parallel()
		eng, _, _, _, _ := setupPhase5TestEngine(t, func(c *config.Config) {
			// Empty uses EffectiveEvidence() default, which must be fail_closed.
			c.Evidence.FailPolicy = ""
		})
		_ = eng.Recorder.Close()
		err := eng.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "mcp_request",
			Operation: "tools/call:read_file",
			Target:    "read_file",
			Decision:  decision.Allow("mcp_stdio", "mcp"),
		})
		if err == nil || !strings.Contains(err.Error(), string(blockreason.EvidenceFailure)) {
			t.Fatalf("expected evidence_failure error under default fail policy, got %v", err)
		}
	})

	t.Run("fail_closed_vs_warn_on_storage_failure", func(t *testing.T) {
		t.Parallel()

		engClosed, _, _, _, _ := setupPhase5TestEngine(t, func(c *config.Config) {
			c.Evidence.FailPolicy = config.EvidenceFailClosed
		})
		// Simulate durable storage failure by closing the underlying flight recorder while keeping Engine active.
		_ = engClosed.Recorder.Close()
		err := engClosed.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "mcp_request",
			Operation: "tools/call:read_file",
			Target:    "read_file",
			Decision:  decision.Allow("mcp_stdio", "mcp"),
		})
		if err == nil || !strings.Contains(err.Error(), string(blockreason.EvidenceFailure)) {
			t.Fatalf("expected evidence_failure error under fail_closed, got %v", err)
		}

		engWarn, _, _, _, auditBuf := setupPhase5TestEngine(t, func(c *config.Config) {
			c.Evidence.FailPolicy = config.EvidenceFailWarn
		})
		_ = engWarn.Recorder.Close()
		err = engWarn.RecordDecision(context.Background(), decision.EvidenceInput{
			EventType: "mcp_request",
			Operation: "tools/call:read_file",
			Target:    "read_file",
			Decision:  decision.Allow("mcp_stdio", "mcp"),
		})
		if err != nil {
			t.Fatalf("expected nil under fail_policy=warn, got %v", err)
		}
		if !strings.Contains(auditBuf.String(), "evidence_persist_error") {
			t.Fatalf("expected audit log evidence_persist_error under warn policy, got %s", auditBuf.String())
		}
	})
}
