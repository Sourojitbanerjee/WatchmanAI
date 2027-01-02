// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/ed25519"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mediation"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

var mediationKeyCache sync.Map // map[string]ed25519.PrivateKey

func loadMediationSigningKey(path string) (ed25519.PrivateKey, bool) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, false
	}
	if cached, ok := mediationKeyCache.Load(p); ok {
		if priv, ok := cached.(ed25519.PrivateKey); ok {
			return priv, true
		}
	}
	priv, err := signing.LoadPrivateKeyFileForPurpose(p, signing.PurposeReceiptSigning)
	if err != nil {
		return nil, false
	}
	mediationKeyCache.Store(p, priv)
	return priv, true
}

func attachMediationHeader(cfg *config.Config, hdr http.Header, action, verdict, actor, receiptID string, hop int) {
	if cfg == nil || hdr == nil || !cfg.MediationEnvelope.Enabled {
		return
	}
	env := mediation.New(action, verdict, actor, cfg.CanonicalPolicyHash(), receiptID, hop, time.Now().UTC())
	if cfg.MediationEnvelope.Sign {
		if priv, ok := loadMediationSigningKey(cfg.MediationEnvelope.SigningKeyPath); ok {
			_ = env.Sign(priv)
		}
	}
	hdr.Set(mediation.HeaderName, env.FormatHeader())
}
