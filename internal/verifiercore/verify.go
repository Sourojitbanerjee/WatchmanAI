// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package verifiercore provides pure, zero-network offline verification helpers
// shared by cmd/watchman-verifier and cmd/watchman-verifier-wasm.
package verifiercore

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/pqcrypto"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/transparency"
)

// VerifyDSSEJSON verifies a DSSE v1 / in-toto Statement v1 envelope offline.
func VerifyDSSEJSON(envelopeJSON []byte, trusted []ed25519.PublicKey) (string, error) {
	var env evidence.DSSEEnvelope
	if err := json.Unmarshal(envelopeJSON, &env); err != nil {
		return "", fmt.Errorf("verifiercore: invalid DSSE JSON: %w", err)
	}
	stmt, kid, err := evidence.VerifyDSSEEnvelope(env, trusted)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("VALID dsse keyid=%s receipt_id=%s verdict=%s", kid, stmt.Predicate.ReceiptID, stmt.Predicate.Verdict), nil
}

// VerifyHybridPQJSON verifies a Watchman hybrid Ed25519 + SLH-DSA-SHAKE-128f signature offline.
func VerifyHybridPQJSON(pubJSON, sigJSON, payload []byte) (string, error) {
	var pub pqcrypto.HybridSigPublicKey
	if err := json.Unmarshal(pubJSON, &pub); err != nil {
		return "", fmt.Errorf("verifiercore: invalid hybrid public key: %w", err)
	}
	var sig pqcrypto.HybridSignature
	if err := json.Unmarshal(sigJSON, &sig); err != nil {
		return "", fmt.Errorf("verifiercore: invalid hybrid signature: %w", err)
	}
	if err := pqcrypto.VerifyHybrid(pub, payload, sig); err != nil {
		return "", err
	}
	return fmt.Sprintf("VALID hybrid_pq key_id=%s", sig.KeyID), nil
}

// VerifyMerkleInclusionJSON verifies an RFC 9162 dual-hash Merkle inclusion proof offline.
func VerifyMerkleInclusionJSON(leafBytes, proofJSON, sthJSON []byte) (string, error) {
	var proof transparency.InclusionProof
	if err := json.Unmarshal(proofJSON, &proof); err != nil {
		return "", fmt.Errorf("verifiercore: invalid inclusion proof: %w", err)
	}
	var sth transparency.SignedTreeHead
	if err := json.Unmarshal(sthJSON, &sth); err != nil {
		return "", fmt.Errorf("verifiercore: invalid STH: %w", err)
	}
	if sth.TreeSize != proof.TreeSize {
		return "", errors.New("verifiercore: proof tree_size does not match STH")
	}
	if err := transparency.VerifyInclusionProof(leafBytes, proof, sth.Root); err != nil {
		return "", err
	}
	return fmt.Sprintf("VALID merkle_inclusion index=%d tree_size=%d", proof.LogIndex, proof.TreeSize), nil
}
