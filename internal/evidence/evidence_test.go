// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence_test

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func buildSignedChain(t *testing.T, dir string, priv ed25519.PrivateKey) []flightrecorder.Entry {
	t.Helper()
	rec, err := flightrecorder.Open(flightrecorder.Config{
		Dir:                dir,
		SigningKey:         priv,
		MaxEntriesPerFile:  2,
		CheckpointInterval: 2,
		SignCheckpoints:    true,
		FsyncPolicy:        flightrecorder.FsyncCheckpoint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()

	verdicts := []decision.Verdict{
		decision.VerdictAllow,
		decision.VerdictBlock,
		decision.VerdictWarn,
		decision.VerdictRequireApproval,
		decision.VerdictContain,
		decision.VerdictKillSwitch,
	}
	var out []flightrecorder.Entry
	for i, v := range verdicts {
		e, err := rec.RecordInput(t.Context(), receipt.BuildInput{
			Timestamp:          time.Date(2026, 12, 15, 2, 0, i, 0, time.UTC),
			AgentID:            "agent-ev",
			SessionID:          "sess-abcdef123456",
			Transport:          "mcp_http",
			ActionCategory:     receipt.CategoryToolInvocation,
			RequestedOperation: "tools/call",
			Target:             "https://user:secret_pass@api.example.com/tool?token=leak123",
			Verdict:            v,
			ReasonCode:         blockreason.DLPMatch,
			Reason:             "test verdict sk-ant-api03-abcdefghijklmnop1234",
		})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func TestEvidenceVerifyAllFiveStatusesAndStandaloneReceipt(t *testing.T) {
	t.Parallel()

	pub, priv, _ := signing.GenerateKeyPair()
	otherPub, _, _ := signing.GenerateKeyPair()
	dir := filepath.Join(t.TempDir(), "evidence")
	entries := buildSignedChain(t, dir, priv)

	// 1. VALID with trusted key.
	res, err := evidence.VerifyPath(dir, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != evidence.StatusValid || !res.AuthenticityVerified || !res.ChainIntact || res.VerifiedEvents != 6 {
		t.Fatalf("expected VALID verified chain, got %+v", res)
	}

	// 2. UNTRUSTED when verified with wrong or missing trusted public keys (hash chain still intact!).
	untrustedRes, _ := evidence.VerifyPath(dir, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{otherPub}})
	if untrustedRes.Status != evidence.StatusUntrusted || untrustedRes.AuthenticityVerified {
		t.Fatalf("expected UNTRUSTED on wrong key, got %+v", untrustedRes)
	}
	noKeyRes, _ := evidence.VerifyPath(dir, evidence.VerifyOptions{})
	if noKeyRes.Status != evidence.StatusUntrusted || noKeyRes.AuthenticityVerified {
		t.Fatalf("expected UNTRUSTED without pinned trusted key, got %+v", noKeyRes)
	}

	// 3. INCOMPLETE when segment 2 is verified without predecessor OR unsigned chain!
	seg2 := filepath.Join(dir, "segments", "seg-000002.jsonl")
	seg2Res, _ := evidence.VerifyPath(seg2, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
	if seg2Res.Status != evidence.StatusIncomplete || seg2Res.AuthenticityVerified {
		t.Fatalf("expected INCOMPLETE for standalone middle segment, got %+v", seg2Res)
	}

	unsignedDir := filepath.Join(t.TempDir(), "unsigned")
	recU, err := flightrecorder.Open(flightrecorder.Config{Dir: unsignedDir, FsyncPolicy: flightrecorder.FsyncNone})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = recU.RecordInput(t.Context(), receipt.BuildInput{
		AgentID: "a", Transport: "fetch", RequestedOperation: "GET", Target: "https://example.com", Verdict: decision.VerdictAllow,
	})
	_ = recU.Close()
	uRes, _ := evidence.VerifyPath(unsignedDir, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
	if uRes.Status != evidence.StatusIncomplete || !uRes.ChainIntact || uRes.AuthenticityVerified {
		t.Fatalf("expected INCOMPLETE (chain intact, authenticity false) on unsigned chain, got %+v", uRes)
	}

	// 4. Standalone receipt JSON verification (VALID with right key, UNTRUSTED with wrong key).
	rcpPath := filepath.Join(t.TempDir(), "receipt.json")
	rb, _ := entries[0].Receipt.CanonicalBytes()
	_ = os.WriteFile(rcpPath, rb, 0o600)
	singleRes, _ := evidence.VerifyPath(rcpPath, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
	if singleRes.Status != evidence.StatusValid || !singleRes.AuthenticityVerified || singleRes.TargetKind != "receipt" {
		t.Fatalf("expected VALID standalone receipt, got %+v", singleRes)
	}

	// 5. UNSUPPORTED on schema_version = 99.
	v99Bytes := strings.Replace(string(rb), fmt.Sprintf(`"schema_version":%d`, receipt.CurrentSchemaVersion), `"schema_version":99`, 1)
	v99Path := filepath.Join(t.TempDir(), "v99.json")
	_ = os.WriteFile(v99Path, []byte(v99Bytes), 0o600)
	v99Res, _ := evidence.VerifyPath(v99Path, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
	if v99Res.Status != evidence.StatusUnsupported {
		t.Fatalf("expected UNSUPPORTED for schema_version=99, got %+v", v99Res)
	}

	// 6. INVALID when entry modified cleanly in segment 1.
	seg1 := filepath.Join(dir, "segments", "seg-000001.jsonl")
	rawSeg1, _ := os.ReadFile(seg1)
	tampered := strings.Replace(string(rawSeg1), `"verdict":"ALLOW"`, `"verdict":"WARN"`, 1)
	_ = os.WriteFile(seg1, []byte(tampered), 0o600)
	invRes, _ := evidence.VerifyPath(dir, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
	if invRes.Status != evidence.StatusInvalid || invRes.AuthenticityVerified {
		t.Fatalf("expected INVALID on tampered segment, got %+v", invRes)
	}
}

func TestEvidenceExportJSONAndJSONLPreservesDistinctionsAndRedaction(t *testing.T) {
	t.Parallel()

	pub, priv, _ := signing.GenerateKeyPair()
	dir := filepath.Join(t.TempDir(), "ev")
	_ = buildSignedChain(t, dir, priv)

	// Export JSON against trusted key -> AuthenticityVerified = true, all 6 verdict buckets populated.
	outJSONDir := filepath.Join(t.TempDir(), "out-json")
	rep, files, err := evidence.Export(dir, evidence.ExportOptions{
		Format:     evidence.ExportFormatJSON,
		OutputPath: outJSONDir,
		Verify:     evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}},
	})
	if err != nil {
		t.Fatalf("Export JSON: %v", err)
	}
	if len(files) != 1 || rep.VerificationStatus != evidence.StatusValid || !rep.AuthenticityVerified ||
		rep.TotalEvents != 6 || rep.AllowedActions != 1 || rep.BlockedActions != 1 ||
		rep.WarningEvents != 1 || rep.ApprovalRequiredActions != 1 ||
		rep.ContainmentEvents != 1 || rep.KillSwitchEvents != 1 {
		t.Fatalf("unexpected export report counts/status: %+v", rep)
	}
	rawExport, _ := os.ReadFile(files[0])
	for _, secret := range []string{"secret_pass", "leak123", "sk-ant-api03-abcdefghijklmnop1234"} {
		if strings.Contains(string(rawExport), secret) {
			t.Fatalf("exported evidence leaked secret %q", secret)
		}
	}

	// Export JSONL WITHOUT trusted key -> must explicitly preserve UNTRUSTED & AuthenticityVerified=false!
	outJSONLDir := filepath.Join(t.TempDir(), "out-jsonl")
	repU, filesL, err := evidence.Export(dir, evidence.ExportOptions{
		Format:     evidence.ExportFormatJSONL,
		OutputPath: outJSONLDir,
	})
	if err != nil {
		t.Fatalf("Export JSONL: %v", err)
	}
	if len(filesL) != 2 || repU.VerificationStatus != evidence.StatusUntrusted || repU.AuthenticityVerified {
		t.Fatalf("untrusted JSONL export must NOT claim authenticity: rep=%+v files=%v", repU, filesL)
	}
	summaryBytes, _ := os.ReadFile(filesL[1])
	var parsedSummary evidence.ExportReport
	if err := json.Unmarshal(summaryBytes, &parsedSummary); err != nil || parsedSummary.AuthenticityVerified {
		t.Fatalf("unexpected summary JSON: %v verified=%v", err, parsedSummary.AuthenticityVerified)
	}
}

func TestEvidenceAuditHardening(t *testing.T) {
	t.Parallel()

	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "ev-audit")
	_ = buildSignedChain(t, dir, priv)

	// 1. Export must refuse a pre-existing symlink output file.
	symOutDir := t.TempDir()
	victim := filepath.Join(symOutDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	symLinkTarget := filepath.Join(symOutDir, "evidence-report.json")
	if err := os.Symlink(victim, symLinkTarget); err != nil {
		t.Fatal(err)
	}
	if _, _, err := evidence.Export(dir, evidence.ExportOptions{
		Format:     evidence.ExportFormatJSON,
		OutputPath: symOutDir,
		Verify:     evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}},
	}); err == nil {
		t.Fatalf("expected Export to refuse pre-existing symlink output target")
	}

	// 2. Truncated checkpoint or missing post-checkpoint entry must mark ChainIntact=false & ChainBreaks >= 1.
	cpPath := filepath.Join(dir, "checkpoints.jsonl")
	rawCP, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cpPath, append(rawCP, []byte(`{"schema_version":1`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	cpRes, err := evidence.VerifyPath(dir, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
	if err != nil {
		t.Fatal(err)
	}
	if cpRes.Status != evidence.StatusInvalid || cpRes.ChainIntact || cpRes.ChainBreaks == 0 {
		t.Fatalf("expected truncated checkpoint to yield INVALID with ChainIntact=false and ChainBreaks>0, got %+v", cpRes)
	}
	// Restore clean checkpoint, then chmod segments/ permissive -> StrictPermissions catches it.
	if err := os.WriteFile(cpPath, rawCP, 0o600); err != nil {
		t.Fatal(err)
	}
	segDir := filepath.Join(dir, "segments")
	if err := os.Chmod(segDir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(segDir, 0o700) })
	permRes, err := evidence.VerifyPath(dir, evidence.VerifyOptions{
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		StrictPermissions: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if permRes.Status != evidence.StatusInvalid || permRes.ChainIntact {
		t.Fatalf("expected StrictPermissions to flag permissive segments dir as INVALID, got %+v", permRes)
	}
}
