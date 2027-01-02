// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transparency

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/pqcrypto"
)

func TestMerkleInclusionConsistencyAndHybridSTH(t *testing.T) {
	t.Parallel()
	leaves := make([][]byte, 13)
	for i := range leaves {
		leaves[i] = []byte(fmt.Sprintf("watchman-receipt-%02d", i))
	}
	sthFull := BuildSTH(leaves)

	// Hybrid PQ + classical STH signing.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := sthFull.SignEd25519(edPriv); err != nil {
		t.Fatal(err)
	}
	if err := sthFull.VerifyEd25519(edPub); err != nil {
		t.Fatalf("VerifyEd25519: %v", err)
	}
	pqPub, pqPriv, err := pqcrypto.GenerateHybridSigKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := sthFull.SignHybridPQ(pqPriv); err != nil {
		t.Fatal(err)
	}
	if err := sthFull.VerifyHybridPQ(pqPub); err != nil {
		t.Fatalf("VerifyHybridPQ: %v", err)
	}

	// Inclusion proofs for every single index must verify cleanly.
	for i := range leaves {
		proof, err := GenerateInclusionProof(leaves, i)
		if err != nil {
			t.Fatalf("GenerateInclusionProof(%d): %v", i, err)
		}
		if err := VerifyInclusionProof(leaves[i], proof, sthFull.Root); err != nil {
			t.Fatalf("VerifyInclusionProof(%d): %v", i, err)
		}
		// Tampered leaf data must fail.
		if err := VerifyInclusionProof([]byte("forged"), proof, sthFull.Root); err == nil {
			t.Fatalf("accepted forged leaf at index %d", i)
		}
	}

	// Consistency proofs for every prefix size 1..13 must verify append-only history.
	for oldSize := 1; oldSize <= len(leaves); oldSize++ {
		sthOld := BuildSTH(leaves[:oldSize])
		cp, err := GenerateConsistencyProof(leaves, oldSize)
		if err != nil {
			t.Fatalf("GenerateConsistencyProof(%d): %v", oldSize, err)
		}
		if err := VerifyConsistencyProof(sthOld.Root, sthFull.Root, cp); err != nil {
			t.Fatalf("VerifyConsistencyProof(old=%d): %v", oldSize, err)
		}
	}

	// Rewritten history at prefix must fail consistency check.
	evil := append([][]byte(nil), leaves...)
	evil[0] = []byte("rewritten-genesis-receipt")
	sthEvil := BuildSTH(evil[:5])
	cp, _ := GenerateConsistencyProof(leaves, 5)
	if err := VerifyConsistencyProof(sthEvil.Root, sthFull.Root, cp); err == nil {
		t.Fatalf("accepted split-view rewritten history")
	}
}
