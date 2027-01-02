// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/jsonrpc"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mediation"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

var mcpMediationKeyCache sync.Map

func loadMCPMediationKey(path string) (ed25519.PrivateKey, bool) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, false
	}
	if cached, ok := mcpMediationKeyCache.Load(p); ok {
		if priv, ok := cached.(ed25519.PrivateKey); ok {
			return priv, true
		}
	}
	priv, err := signing.LoadPrivateKeyFileForPurpose(p, signing.PurposeReceiptSigning)
	if err != nil {
		return nil, false
	}
	mcpMediationKeyCache.Store(p, priv)
	return priv, true
}

// attachMCPMediationMeta injects Watchman's RFC 8941 mediation envelope into
// params._meta["ai.watchman/mediation"] when mediation_envelope.enabled is true.
func attachMCPMediationMeta(cfg *config.Config, env *jsonrpc.Envelope, toolName, verdict, agentID string) *jsonrpc.Envelope {
	if cfg == nil || env == nil || !cfg.MediationEnvelope.Enabled || len(env.Params) == 0 {
		return env
	}
	var obj map[string]any
	if err := json.Unmarshal(env.Params, &obj); err != nil || obj == nil {
		return env
	}
	metaMap, _ := obj["_meta"].(map[string]any)
	if metaMap == nil {
		metaMap = make(map[string]any, 1)
	}
	me := mediation.New("tools/call:"+toolName, verdict, agentID, cfg.CanonicalPolicyHash(), "", 0, time.Now().UTC())
	if cfg.MediationEnvelope.Sign {
		if priv, ok := loadMCPMediationKey(cfg.MediationEnvelope.SigningKeyPath); ok {
			_ = me.Sign(priv)
		}
	}
	metaMap[mediation.MCPMetaKey] = me.ToMCPMeta()
	obj["_meta"] = metaMap
	newParams, err := json.Marshal(obj)
	if err != nil {
		return env
	}
	updated := *env
	updated.Params = newParams
	return &updated
}
