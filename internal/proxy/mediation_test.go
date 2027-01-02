// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mediation"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func TestAttachMediationHeaderSigned(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "receipt.key")
	if err := signing.SavePrivateKeyJSON(priv, signing.PurposeReceiptSigning, keyPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.MediationEnvelope = config.MediationEnvelopeConfig{
		Enabled:        true,
		Sign:           true,
		SigningKeyPath: keyPath,
	}
	hdr := make(http.Header)
	attachMediationHeader(cfg, hdr, "POST", "allow", "agent-01", "req-42", 2)
	raw := hdr.Get(mediation.HeaderName)
	if raw == "" {
		t.Fatal("expected Watchman-Mediation header to be set")
	}
	env, err := mediation.ParseHeader(raw)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if _, err := env.Verify([]ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if env.Hop != 2 || env.Action != "post" || env.Verdict != "allow" || env.Actor != "agent-01" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}
