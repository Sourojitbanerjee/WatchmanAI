// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package transparency implements an RFC 9162 / RFC 6962 domain-separated
// binary Merkle transparency log with dual SHA-256 + SHA3-256 roots, inclusion
// proofs, append-only consistency proofs, and optional hybrid post-quantum
// Signed Tree Heads (Ed25519 + SLH-DSA-SHAKE-128f).
package transparency

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/pqcrypto"
)

const (
	// SchemaID identifies Watchman's RFC 9162 dual-hash transparency log proofs.
	SchemaID        = "watchman.merkle-transparency/v1"
	sthDomainPrefix = "watchman-sth-v1\x00"
)

// DualHash binds both SHA-256 and SHA3-256 digests so breaking either hash
// family alone cannot forge a Merkle tree node or leaf.
type DualHash struct {
	SHA256  [32]byte
	SHA3256 [32]byte
}

// HexPair encodes a DualHash as hex strings.
type HexPair struct {
	SHA256   string `json:"sha256"`
	SHA3_256 string `json:"sha3_256"`
}

func (d DualHash) toHex() HexPair {
	return HexPair{
		SHA256:   hex.EncodeToString(d.SHA256[:]),
		SHA3_256: hex.EncodeToString(d.SHA3256[:]),
	}
}

func parseHexPair(p HexPair) (DualHash, error) {
	var d DualHash
	b2, err := hex.DecodeString(p.SHA256)
	if err != nil || len(b2) != 32 {
		return d, errors.New("transparency: invalid sha256 digest")
	}
	b3, err := hex.DecodeString(p.SHA3_256)
	if err != nil || len(b3) != 32 {
		return d, errors.New("transparency: invalid sha3_256 digest")
	}
	copy(d.SHA256[:], b2)
	copy(d.SHA3256[:], b3)
	return d, nil
}

// LeafHash computes RFC 9162 domain-separated leaf hash: H(0x00 || data).
func LeafHash(data []byte) DualHash {
	h2 := sha256.New()
	_, _ = h2.Write([]byte{0x00})
	_, _ = h2.Write(data)
	h3 := sha3.New256()
	_, _ = h3.Write([]byte{0x00})
	_, _ = h3.Write(data)
	var out DualHash
	copy(out.SHA256[:], h2.Sum(nil))
	copy(out.SHA3256[:], h3.Sum(nil))
	return out
}

// NodeHash computes RFC 9162 domain-separated interior node hash: H(0x01 || left || right).
func NodeHash(left, right DualHash) DualHash {
	h2 := sha256.New()
	_, _ = h2.Write([]byte{0x01})
	_, _ = h2.Write(left.SHA256[:])
	_, _ = h2.Write(right.SHA256[:])
	h3 := sha3.New256()
	_, _ = h3.Write([]byte{0x01})
	_, _ = h3.Write(left.SHA3256[:])
	_, _ = h3.Write(right.SHA3256[:])
	var out DualHash
	copy(out.SHA256[:], h2.Sum(nil))
	copy(out.SHA3256[:], h3.Sum(nil))
	return out
}

func emptyHash() DualHash {
	return DualHash{
		SHA256:  sha256.Sum256(nil),
		SHA3256: sha3.Sum256(nil),
	}
}

func largestPowerOfTwoLessThan(n int) int {
	return 1 << (bits.Len(uint(n-1)) - 1)
}

// Root computes the RFC 9162 MTH (Merkle Tree Hash) over leaves.
func Root(leaves []DualHash) DualHash {
	n := len(leaves)
	if n == 0 {
		return emptyHash()
	}
	if n == 1 {
		return leaves[0]
	}
	k := largestPowerOfTwoLessThan(n)
	return NodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// SignedTreeHead commits to a Merkle log size and dual-hash root.
type SignedTreeHead struct {
	Schema      string                    `json:"schema"`
	TreeSize    int                       `json:"tree_size"`
	Timestamp   string                    `json:"timestamp"`
	Root        HexPair                   `json:"root"`
	Ed25519Sig  string                    `json:"ed25519_sig_b64,omitempty"`
	HybridPQSig *pqcrypto.HybridSignature `json:"hybrid_pq_sig,omitempty"`
}

func (s SignedTreeHead) signingBytes() []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(s.TreeSize))
	out := make([]byte, 0, 192)
	out = append(out, sthDomainPrefix...)
	out = append(out, buf[:]...)
	out = append(out, s.Root.SHA256...)
	out = append(out, 0)
	out = append(out, s.Root.SHA3_256...)
	out = append(out, 0)
	out = append(out, s.Timestamp...)
	return out
}

// BuildSTH constructs an unsigned SignedTreeHead over raw leaf payloads.
func BuildSTH(rawLeaves [][]byte) SignedTreeHead {
	leaves := make([]DualHash, len(rawLeaves))
	for i, b := range rawLeaves {
		leaves[i] = LeafHash(b)
	}
	return SignedTreeHead{
		Schema:    SchemaID,
		TreeSize:  len(leaves),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Root:      Root(leaves).toHex(),
	}
}

// SignEd25519 signs s using an Ed25519 private key.
func (s *SignedTreeHead) SignEd25519(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("transparency: invalid Ed25519 private key")
	}
	sig := ed25519.Sign(priv, s.signingBytes())
	s.Ed25519Sig = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifyEd25519 verifies s's Ed25519 signature.
func (s SignedTreeHead) VerifyEd25519(pub ed25519.PublicKey) error {
	if s.Schema != SchemaID {
		return fmt.Errorf("transparency: unsupported schema %q", s.Schema)
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("transparency: invalid Ed25519 public key")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Ed25519Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("transparency: malformed Ed25519 STH signature")
	}
	if !ed25519.Verify(pub, s.signingBytes(), sig) {
		return errors.New("transparency: Ed25519 STH signature invalid")
	}
	return nil
}

// SignHybridPQ signs s using Watchman's hybrid Ed25519 + SLH-DSA-SHAKE-128f key.
func (s *SignedTreeHead) SignHybridPQ(priv pqcrypto.HybridSigPrivateKey) error {
	sig, err := pqcrypto.SignHybrid(priv, s.signingBytes(), "merkle-sth")
	if err != nil {
		return err
	}
	s.HybridPQSig = &sig
	return nil
}

// VerifyHybridPQ enforces strict AND hybrid Ed25519 + SLH-DSA-SHAKE-128f STH verification.
func (s SignedTreeHead) VerifyHybridPQ(pub pqcrypto.HybridSigPublicKey) error {
	if s.HybridPQSig == nil {
		return errors.New("transparency: missing hybrid PQ STH signature")
	}
	return pqcrypto.VerifyHybrid(pub, s.signingBytes(), *s.HybridPQSig)
}

// InclusionProof proves that leaf data at LogIndex is committed in Root of TreeSize.
type InclusionProof struct {
	Schema    string    `json:"schema"`
	LogIndex  int       `json:"log_index"`
	TreeSize  int       `json:"tree_size"`
	Leaf      HexPair   `json:"leaf"`
	AuditPath []HexPair `json:"audit_path"`
}

func path(m int, leaves []DualHash) []DualHash {
	n := len(leaves)
	if n <= 1 {
		return nil
	}
	k := largestPowerOfTwoLessThan(n)
	if m < k {
		p := path(m, leaves[:k])
		return append(p, Root(leaves[k:]))
	}
	p := path(m-k, leaves[k:])
	return append(p, Root(leaves[:k]))
}

// GenerateInclusionProof computes an RFC 9162 audit path for rawLeaves[index].
func GenerateInclusionProof(rawLeaves [][]byte, index int) (InclusionProof, error) {
	if index < 0 || index >= len(rawLeaves) {
		return InclusionProof{}, fmt.Errorf("transparency: index %d out of range [0, %d)", index, len(rawLeaves))
	}
	leaves := make([]DualHash, len(rawLeaves))
	for i, b := range rawLeaves {
		leaves[i] = LeafHash(b)
	}
	hashes := path(index, leaves)
	audit := make([]HexPair, len(hashes))
	for i, h := range hashes {
		audit[i] = h.toHex()
	}
	return InclusionProof{
		Schema:    SchemaID,
		LogIndex:  index,
		TreeSize:  len(leaves),
		Leaf:      leaves[index].toHex(),
		AuditPath: audit,
	}, nil
}

// VerifyInclusionProof verifies RFC 9162 §2.1.3 audit path against expectedRoot.
func VerifyInclusionProof(leafData []byte, proof InclusionProof, expectedRoot HexPair) error {
	if proof.Schema != SchemaID {
		return fmt.Errorf("transparency: unsupported schema %q", proof.Schema)
	}
	if proof.TreeSize <= 0 || proof.LogIndex < 0 || proof.LogIndex >= proof.TreeSize {
		return errors.New("transparency: invalid inclusion proof bounds")
	}
	wantRoot, err := parseHexPair(expectedRoot)
	if err != nil {
		return err
	}
	fn := uint64(proof.LogIndex)
	sn := uint64(proof.TreeSize - 1)
	r := LeafHash(leafData)
	claimedLeaf, err := parseHexPair(proof.Leaf)
	if err != nil || claimedLeaf != r {
		return errors.New("transparency: leaf hash mismatch")
	}
	for _, hp := range proof.AuditPath {
		p, err := parseHexPair(hp)
		if err != nil {
			return err
		}
		if sn == 0 {
			return errors.New("transparency: inclusion proof too long")
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return errors.New("transparency: inclusion proof truncated")
	}
	if r != wantRoot {
		return errors.New("transparency: root hash mismatch")
	}
	return nil
}

// ConsistencyProof proves tree of OldSize is an append-only prefix of tree of NewSize.
type ConsistencyProof struct {
	Schema  string    `json:"schema"`
	OldSize int       `json:"old_size"`
	NewSize int       `json:"new_size"`
	Path    []HexPair `json:"path"`
}

func subproof(m int, leaves []DualHash, b bool) []DualHash {
	n := len(leaves)
	if m == n {
		if b {
			return nil
		}
		return []DualHash{Root(leaves)}
	}
	k := largestPowerOfTwoLessThan(n)
	if m <= k {
		p := subproof(m, leaves[:k], b)
		return append(p, Root(leaves[k:]))
	}
	p := subproof(m-k, leaves[k:], false)
	return append(p, Root(leaves[:k]))
}

// GenerateConsistencyProof computes an RFC 9162 §2.1.4 consistency proof between oldSize and len(rawLeaves).
func GenerateConsistencyProof(rawLeaves [][]byte, oldSize int) (ConsistencyProof, error) {
	newSize := len(rawLeaves)
	if oldSize < 1 || oldSize > newSize {
		return ConsistencyProof{}, fmt.Errorf("transparency: invalid consistency sizes old=%d new=%d", oldSize, newSize)
	}
	leaves := make([]DualHash, newSize)
	for i, b := range rawLeaves {
		leaves[i] = LeafHash(b)
	}
	hashes := subproof(oldSize, leaves, true)
	out := make([]HexPair, len(hashes))
	for i, h := range hashes {
		out[i] = h.toHex()
	}
	return ConsistencyProof{
		Schema:  SchemaID,
		OldSize: oldSize,
		NewSize: newSize,
		Path:    out,
	}, nil
}

// VerifyConsistencyProof verifies RFC 9162 §2.1.4 append-only history preservation.
func VerifyConsistencyProof(oldRootHex, newRootHex HexPair, proof ConsistencyProof) error {
	if proof.Schema != SchemaID {
		return fmt.Errorf("transparency: unsupported schema %q", proof.Schema)
	}
	if proof.OldSize < 1 || proof.NewSize < proof.OldSize {
		return errors.New("transparency: invalid consistency sizes")
	}
	oldRoot, err := parseHexPair(oldRootHex)
	if err != nil {
		return err
	}
	newRoot, err := parseHexPair(newRootHex)
	if err != nil {
		return err
	}
	if proof.OldSize == proof.NewSize {
		if len(proof.Path) != 0 || oldRoot != newRoot {
			return errors.New("transparency: equal-size roots differ")
		}
		return nil
	}
	if len(proof.Path) == 0 {
		return errors.New("transparency: empty consistency path")
	}
	nodes := make([]DualHash, len(proof.Path))
	for i, hp := range proof.Path {
		n, err := parseHexPair(hp)
		if err != nil {
			return err
		}
		nodes[i] = n
	}
	idx := 0
	if isPowerOfTwo(proof.OldSize) {
		nodes = append([]DualHash{oldRoot}, nodes...)
	}
	fn := uint64(proof.OldSize - 1)
	sn := uint64(proof.NewSize - 1)
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr := nodes[idx]
	sr := nodes[idx]
	idx++
	for ; idx < len(nodes); idx++ {
		c := nodes[idx]
		if sn == 0 {
			return errors.New("transparency: consistency proof too long")
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || fr != oldRoot || sr != newRoot {
		return errors.New("transparency: consistency proof verification failed")
	}
	return nil
}

func isPowerOfTwo(n int) bool {
	return n > 0 && (n&(n-1)) == 0
}
