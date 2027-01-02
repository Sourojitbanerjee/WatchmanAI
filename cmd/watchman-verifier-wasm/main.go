// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

// Command watchman-verifier-wasm exposes Watchman's offline cryptographic
// verifier (DSSE v1, Hybrid Ed25519+SLH-DSA-SHAKE-128f, RFC 9162 Merkle proofs)
// directly to browsers with zero server round-trips.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"syscall/js"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/verifiercore"
)

func main() {
	api := map[string]any{
		"verifyDSSE": js.FuncOf(func(_ js.Value, args []js.Value) any {
			if len(args) < 2 {
				return errorResult("expected (envelopeJSON, pubKeyHexOrPEM)")
			}
			pub, err := signing.ParsePublicKey(args[1].String())
			if err != nil {
				return errorResult(err.Error())
			}
			msg, err := verifiercore.VerifyDSSEJSON([]byte(args[0].String()), []ed25519.PublicKey{pub})
			if err != nil {
				return errorResult(err.Error())
			}
			return okResult(msg)
		}),
		"verifyHybridPQ": js.FuncOf(func(_ js.Value, args []js.Value) any {
			if len(args) < 3 {
				return errorResult("expected (pubJSON, sigJSON, payloadText)")
			}
			msg, err := verifiercore.VerifyHybridPQJSON([]byte(args[0].String()), []byte(args[1].String()), []byte(args[2].String()))
			if err != nil {
				return errorResult(err.Error())
			}
			return okResult(msg)
		}),
		"verifyMerkleInclusion": js.FuncOf(func(_ js.Value, args []js.Value) any {
			if len(args) < 3 {
				return errorResult("expected (leafText, proofJSON, sthJSON)")
			}
			msg, err := verifiercore.VerifyMerkleInclusionJSON([]byte(args[0].String()), []byte(args[1].String()), []byte(args[2].String()))
			if err != nil {
				return errorResult(err.Error())
			}
			return okResult(msg)
		}),
	}
	js.Global().Set("WatchmanVerifier", js.ValueOf(api))
	select {}
}

func okResult(msg string) string {
	b, _ := json.Marshal(map[string]any{"valid": true, "message": msg})
	return string(b)
}

func errorResult(errMsg string) string {
	b, _ := json.Marshal(map[string]any{"valid": false, "error": errMsg})
	return string(b)
}
