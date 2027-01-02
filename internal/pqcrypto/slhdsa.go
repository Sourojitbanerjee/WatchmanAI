// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package pqcrypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
)

// randReader aliases crypto/rand.Reader for clean package reuse.
var randReader = rand.Reader

// NIST FIPS 205 SLH-DSA-SHAKE-128f parameter set (stateless hash-based signatures).
// Pure symmetric design over crypto/sha3 SHAKE256: zero lattice arithmetic, zero
// floating-point operations, zero rejection-sampling loops.
//
// Honesty note: verify against official NIST ACVP KAT vectors externally before
// claiming formal FIPS 205 module validation or third-party certification.
const (
	slhN       = 16
	slhH       = 66
	slhD       = 22
	slhHP      = 3 // h / d
	slhA       = 6
	slhK       = 33
	slhLgw     = 4
	slhW       = 16
	slhLen1    = 32 // ceil(8*n / lgw)
	slhLen2    = 3  // floor(log2(len1*(w-1)) / lgw) + 1
	slhWotsLen = slhLen1 + slhLen2
	slhM       = 34 // ceil(k*a/8) + ceil((h-hp)/8) + ceil(hp/8) = 25 + 8 + 1
	slhMDBytes = 25

	// SLHDSAPublicKeySize is 2*n = 32 bytes (PK.seed || PK.root).
	SLHDSAPublicKeySize = 2 * slhN
	// SLHDSAPrivateKeySize is 4*n = 64 bytes (SK.seed || SK.prf || PK.seed || PK.root).
	SLHDSAPrivateKeySize = 4 * slhN
	// SLHDSASignatureSize is (1 + k*(1+a) + h + d*len) * n = 17,088 bytes.
	SLHDSASignatureSize = (1 + slhK*(1+slhA) + slhH + slhD*slhWotsLen) * slhN

	adrsWotsHash uint32 = 0
	adrsWotsPK   uint32 = 1
	adrsHashTree uint32 = 2
	adrsForsTree uint32 = 3
	adrsForsRoot uint32 = 4
	adrsWotsPRF  uint32 = 5
	adrsForsPRF  uint32 = 6
)

type slhAdrs [32]byte

func (a *slhAdrs) setLayer(l uint32) {
	binary.BigEndian.PutUint32(a[0:4], l)
}

func (a *slhAdrs) setTree(t uint64) {
	// Bytes 4..7 remain 0 for 64-bit tree index inside 96-bit field.
	binary.BigEndian.PutUint32(a[4:8], 0)
	binary.BigEndian.PutUint64(a[8:16], t)
}

func (a *slhAdrs) setTypeAndClear(typ uint32) {
	binary.BigEndian.PutUint32(a[16:20], typ)
	for i := 20; i < 32; i++ {
		a[i] = 0
	}
}

func (a *slhAdrs) setKeyPair(kp uint32) {
	binary.BigEndian.PutUint32(a[20:24], kp)
}

func (a *slhAdrs) getKeyPair() uint32 {
	return binary.BigEndian.Uint32(a[20:24])
}

func (a *slhAdrs) setChain(c uint32) {
	binary.BigEndian.PutUint32(a[24:28], c)
}

func (a *slhAdrs) setTreeHeight(h uint32) {
	binary.BigEndian.PutUint32(a[24:28], h)
}

func (a *slhAdrs) setHash(h uint32) {
	binary.BigEndian.PutUint32(a[28:32], h)
}

func (a *slhAdrs) setTreeIndex(idx uint32) {
	binary.BigEndian.PutUint32(a[28:32], idx)
}

func shakeHash(out []byte, parts ...[]byte) {
	h := sha3.NewSHAKE256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	_, _ = h.Read(out)
}

func slhF(pkSeed []byte, adrs *slhAdrs, m1 []byte, out []byte) {
	shakeHash(out[:slhN], pkSeed, adrs[:], m1)
}

func slhHashPair(pkSeed []byte, adrs *slhAdrs, m1, m2 []byte, out []byte) {
	shakeHash(out[:slhN], pkSeed, adrs[:], m1, m2)
}

func slhT(pkSeed []byte, adrs *slhAdrs, ml []byte, out []byte) {
	shakeHash(out[:slhN], pkSeed, adrs[:], ml)
}

func slhPRF(pkSeed, skSeed []byte, adrs *slhAdrs, out []byte) {
	shakeHash(out[:slhN], pkSeed, adrs[:], skSeed)
}

func slhPRFMsg(skPRF, optRand, msgPrime []byte, out []byte) {
	shakeHash(out[:slhN], skPRF, optRand, msgPrime)
}

func slhHMsg(r, pkSeed, pkRoot, msgPrime []byte, out []byte) {
	shakeHash(out[:slhM], r, pkSeed, pkRoot, msgPrime)
}

// base2b implements FIPS 205 Algorithm 4 for b in 1..8.
func base2b(in []byte, b, outLen int) []uint32 {
	out := make([]uint32, outLen)
	var acc uint32
	bits := 0
	idx := 0
	mask := uint32((1 << b) - 1)
	for i := range outLen {
		for bits < b {
			acc = (acc << 8) | uint32(in[idx])
			idx++
			bits += 8
		}
		bits -= b
		out[i] = (acc >> bits) & mask
	}
	return out
}

func wotsChain(x []byte, start, steps uint32, pkSeed []byte, adrs *slhAdrs, out []byte) {
	var tmp [slhN]byte
	copy(tmp[:], x[:slhN])
	for j := start; j < start+steps; j++ {
		adrs.setHash(j)
		var next [slhN]byte
		slhF(pkSeed, adrs, tmp[:], next[:])
		tmp = next
	}
	copy(out[:slhN], tmp[:])
}

func wotsMsgAndChecksum(msg []byte) []uint32 {
	vals := base2b(msg, slhLgw, slhLen1)
	var csum uint32
	for _, v := range vals {
		csum += (slhW - 1) - v
	}
	// len2=3, lgw=4 => pad by (8 - 12%8)%8 = 4 bits into 2 bytes.
	csum <<= 4
	var csumBytes [2]byte
	binary.BigEndian.PutUint16(csumBytes[:], uint16(csum))
	return append(vals, base2b(csumBytes[:], slhLgw, slhLen2)...)
}

func wotsPKGen(skSeed, pkSeed []byte, adrs *slhAdrs, out []byte) {
	skAdrs := *adrs
	skAdrs.setTypeAndClear(adrsWotsPRF)
	skAdrs.setKeyPair(adrs.getKeyPair())

	var tmp [slhWotsLen * slhN]byte
	var sk [slhN]byte
	for i := range uint32(slhWotsLen) {
		skAdrs.setChain(i)
		slhPRF(pkSeed, skSeed, &skAdrs, sk[:])
		adrs.setChain(i)
		wotsChain(sk[:], 0, slhW-1, pkSeed, adrs, tmp[i*slhN:(i+1)*slhN])
	}
	pkAdrs := *adrs
	pkAdrs.setTypeAndClear(adrsWotsPK)
	pkAdrs.setKeyPair(adrs.getKeyPair())
	slhT(pkSeed, &pkAdrs, tmp[:], out)
}

func wotsSign(msg, skSeed, pkSeed []byte, adrs *slhAdrs, sigOut []byte) {
	digits := wotsMsgAndChecksum(msg)
	skAdrs := *adrs
	skAdrs.setTypeAndClear(adrsWotsPRF)
	skAdrs.setKeyPair(adrs.getKeyPair())
	var sk [slhN]byte
	for i, d := range digits {
		skAdrs.setChain(uint32(i))
		slhPRF(pkSeed, skSeed, &skAdrs, sk[:])
		adrs.setChain(uint32(i))
		wotsChain(sk[:], 0, d, pkSeed, adrs, sigOut[i*slhN:(i+1)*slhN])
	}
}

func wotsPKFromSig(sig, msg, pkSeed []byte, adrs *slhAdrs, out []byte) {
	digits := wotsMsgAndChecksum(msg)
	var tmp [slhWotsLen * slhN]byte
	for i, d := range digits {
		adrs.setChain(uint32(i))
		wotsChain(sig[i*slhN:(i+1)*slhN], d, (slhW-1)-d, pkSeed, adrs, tmp[i*slhN:(i+1)*slhN])
	}
	pkAdrs := *adrs
	pkAdrs.setTypeAndClear(adrsWotsPK)
	pkAdrs.setKeyPair(adrs.getKeyPair())
	slhT(pkSeed, &pkAdrs, tmp[:], out)
}

func xmssNode(skSeed []byte, i, z uint32, pkSeed []byte, adrs *slhAdrs, out []byte) {
	if z == 0 {
		adrs.setTypeAndClear(adrsWotsHash)
		adrs.setKeyPair(i)
		wotsPKGen(skSeed, pkSeed, adrs, out)
		return
	}
	var lnode, rnode [slhN]byte
	xmssNode(skSeed, 2*i, z-1, pkSeed, adrs, lnode[:])
	xmssNode(skSeed, 2*i+1, z-1, pkSeed, adrs, rnode[:])
	adrs.setTypeAndClear(adrsHashTree)
	adrs.setTreeHeight(z)
	adrs.setTreeIndex(i)
	slhHashPair(pkSeed, adrs, lnode[:], rnode[:], out)
}

func xmssSign(msg, skSeed []byte, idx uint32, pkSeed []byte, adrs *slhAdrs, sigOut []byte) {
	for j := range uint32(slhHP) {
		k := (idx >> j) ^ 1
		xmssNode(skSeed, k, j, pkSeed, adrs, sigOut[(slhWotsLen+int(j))*slhN:(slhWotsLen+int(j)+1)*slhN])
	}
	adrs.setTypeAndClear(adrsWotsHash)
	adrs.setKeyPair(idx)
	wotsSign(msg, skSeed, pkSeed, adrs, sigOut[:slhWotsLen*slhN])
}

func xmssPKFromSig(idx uint32, sig, msg, pkSeed []byte, adrs *slhAdrs, out []byte) {
	adrs.setTypeAndClear(adrsWotsHash)
	adrs.setKeyPair(idx)
	var node0 [slhN]byte
	wotsPKFromSig(sig[:slhWotsLen*slhN], msg, pkSeed, adrs, node0[:])

	adrs.setTypeAndClear(adrsHashTree)
	adrs.setTreeIndex(idx)
	auth := sig[slhWotsLen*slhN:]
	for k := range uint32(slhHP) {
		adrs.setTreeHeight(k + 1)
		var next [slhN]byte
		authNode := auth[k*slhN : (k+1)*slhN]
		if ((idx >> k) & 1) == 0 {
			adrs.setTreeIndex(adrsTreeIndex(adrs) / 2)
			slhHashPair(pkSeed, adrs, node0[:], authNode, next[:])
		} else {
			adrs.setTreeIndex((adrsTreeIndex(adrs) - 1) / 2)
			slhHashPair(pkSeed, adrs, authNode, node0[:], next[:])
		}
		node0 = next
	}
	copy(out[:slhN], node0[:])
}

func adrsTreeIndex(a *slhAdrs) uint32 {
	return binary.BigEndian.Uint32(a[28:32])
}

func forsSKGen(skSeed, pkSeed []byte, adrs *slhAdrs, idx uint32, out []byte) {
	skAdrs := *adrs
	skAdrs.setTypeAndClear(adrsForsPRF)
	skAdrs.setKeyPair(adrs.getKeyPair())
	skAdrs.setTreeIndex(idx)
	slhPRF(pkSeed, skSeed, &skAdrs, out)
}

func forsNode(skSeed []byte, i, z uint32, pkSeed []byte, adrs *slhAdrs, out []byte) {
	if z == 0 {
		var sk [slhN]byte
		forsSKGen(skSeed, pkSeed, adrs, i, sk[:])
		adrs.setTreeHeight(0)
		adrs.setTreeIndex(i)
		slhF(pkSeed, adrs, sk[:], out)
		return
	}
	var lnode, rnode [slhN]byte
	forsNode(skSeed, 2*i, z-1, pkSeed, adrs, lnode[:])
	forsNode(skSeed, 2*i+1, z-1, pkSeed, adrs, rnode[:])
	adrs.setTreeHeight(z)
	adrs.setTreeIndex(i)
	slhHashPair(pkSeed, adrs, lnode[:], rnode[:], out)
}

func forsSign(md, skSeed, pkSeed []byte, adrs *slhAdrs, sigOut []byte) {
	indices := base2b(md, slhA, slhK)
	stride := (1 + slhA) * slhN
	for i := range uint32(slhK) {
		off := int(i) * stride
		globalIdx := (i << slhA) + indices[i]
		forsSKGen(skSeed, pkSeed, adrs, globalIdx, sigOut[off:off+slhN])
		for j := range uint32(slhA) {
			s := (indices[i] >> j) ^ 1
			forsNode(skSeed, (i<<(slhA-j))+s, j, pkSeed, adrs, sigOut[off+(1+int(j))*slhN:off+(2+int(j))*slhN])
		}
	}
}

func forsPKFromSig(forsSig, md, pkSeed []byte, adrs *slhAdrs, out []byte) {
	indices := base2b(md, slhA, slhK)
	var roots [slhK * slhN]byte
	stride := (1 + slhA) * slhN
	for i := range uint32(slhK) {
		off := int(i) * stride
		sk := forsSig[off : off+slhN]
		auth := forsSig[off+slhN : off+stride]
		adrs.setTreeHeight(0)
		adrs.setTreeIndex((i << slhA) + indices[i])
		var node0 [slhN]byte
		slhF(pkSeed, adrs, sk, node0[:])
		for j := range uint32(slhA) {
			adrs.setTreeHeight(j + 1)
			var next [slhN]byte
			authNode := auth[j*slhN : (j+1)*slhN]
			if ((indices[i] >> j) & 1) == 0 {
				adrs.setTreeIndex(adrsTreeIndex(adrs) / 2)
				slhHashPair(pkSeed, adrs, node0[:], authNode, next[:])
			} else {
				adrs.setTreeIndex((adrsTreeIndex(adrs) - 1) / 2)
				slhHashPair(pkSeed, adrs, authNode, node0[:], next[:])
			}
			node0 = next
		}
		copy(roots[i*slhN:(i+1)*slhN], node0[:])
	}
	rootsAdrs := *adrs
	rootsAdrs.setTypeAndClear(adrsForsRoot)
	rootsAdrs.setKeyPair(adrs.getKeyPair())
	slhT(pkSeed, &rootsAdrs, roots[:], out)
}

func htSign(msg, skSeed, pkSeed []byte, idxTree uint64, idxLeaf uint32, sigOut []byte) {
	var adrs slhAdrs
	xmssStride := (slhWotsLen + slhHP) * slhN
	var root [slhN]byte
	copy(root[:], msg[:slhN])
	for j := range uint32(slhD) {
		adrs.setLayer(j)
		adrs.setTree(idxTree)
		off := int(j) * xmssStride
		xmssSign(root[:], skSeed, idxLeaf, pkSeed, &adrs, sigOut[off:off+xmssStride])
		if j < slhD-1 {
			xmssPKFromSig(idxLeaf, sigOut[off:off+xmssStride], root[:], pkSeed, &adrs, root[:])
			idxLeaf = uint32(idxTree & ((1 << slhHP) - 1))
			idxTree >>= slhHP
		}
	}
}

func htVerify(msg, htSig, pkSeed []byte, idxTree uint64, idxLeaf uint32, pkRoot []byte) bool {
	var adrs slhAdrs
	xmssStride := (slhWotsLen + slhHP) * slhN
	var node [slhN]byte
	copy(node[:], msg[:slhN])
	for j := range uint32(slhD) {
		adrs.setLayer(j)
		adrs.setTree(idxTree)
		off := int(j) * xmssStride
		xmssPKFromSig(idxLeaf, htSig[off:off+xmssStride], node[:], pkSeed, &adrs, node[:])
		if j < slhD-1 {
			idxLeaf = uint32(idxTree & ((1 << slhHP) - 1))
			idxTree >>= slhHP
		}
	}
	return bytes.Equal(node[:], pkRoot[:slhN])
}

func buildMsgPrime(ctx, msg []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("pqcrypto: SLH-DSA context exceeds 255 bytes")
	}
	out := make([]byte, 2+len(ctx)+len(msg))
	out[0] = 0x00 // pure SLH-DSA domain separator
	out[1] = byte(len(ctx))
	copy(out[2:], ctx)
	copy(out[2+len(ctx):], msg)
	return out, nil
}

func splitDigest(digest []byte) (md []byte, idxTree uint64, idxLeaf uint32) {
	md = digest[:slhMDBytes]
	idxTree = binary.BigEndian.Uint64(digest[slhMDBytes:slhMDBytes+8]) & ((1 << (slhH - slhHP)) - 1)
	idxLeaf = uint32(digest[slhMDBytes+8] & ((1 << slhHP) - 1))
	return md, idxTree, idxLeaf
}

// SLHDSAGenerateKey generates a fresh FIPS 205 SLH-DSA-SHAKE-128f keypair.
func SLHDSAGenerateKey() (pub, priv []byte, err error) {
	var seed [3 * slhN]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, err
	}
	defer ClearBytes(seed[:])
	return SLHDSANewKeyFromSeeds(seed[:slhN], seed[slhN:2*slhN], seed[2*slhN:])
}

// SLHDSANewKeyFromSeeds derives an SLH-DSA-SHAKE-128f keypair deterministically from 3*16-byte seeds.
func SLHDSANewKeyFromSeeds(skSeed, skPRF, pkSeed []byte) (pub, priv []byte, err error) {
	if len(skSeed) != slhN || len(skPRF) != slhN || len(pkSeed) != slhN {
		return nil, nil, fmt.Errorf("pqcrypto: SLH-DSA seeds must each be %d bytes", slhN)
	}
	var adrs slhAdrs
	adrs.setLayer(slhD - 1)
	var pkRoot [slhN]byte
	xmssNode(skSeed, 0, slhHP, pkSeed, &adrs, pkRoot[:])

	pub = make([]byte, SLHDSAPublicKeySize)
	copy(pub[:slhN], pkSeed)
	copy(pub[slhN:], pkRoot[:])

	priv = make([]byte, SLHDSAPrivateKeySize)
	copy(priv[:slhN], skSeed)
	copy(priv[slhN:2*slhN], skPRF)
	copy(priv[2*slhN:3*slhN], pkSeed)
	copy(priv[3*slhN:], pkRoot[:])
	return pub, priv, nil
}

// SLHDSASign produces a pure FIPS 205 SLH-DSA-SHAKE-128f signature over msg with optional ctx (<=255 bytes).
// When deterministic is false, fresh randomness hedges against fault/side-channel attacks.
func SLHDSASign(priv, msg, ctx []byte, deterministic bool) ([]byte, error) {
	if len(priv) != SLHDSAPrivateKeySize {
		return nil, fmt.Errorf("pqcrypto: invalid SLH-DSA private key length %d", len(priv))
	}
	msgPrime, err := buildMsgPrime(ctx, msg)
	if err != nil {
		return nil, err
	}
	skSeed := priv[:slhN]
	skPRF := priv[slhN : 2*slhN]
	pkSeed := priv[2*slhN : 3*slhN]
	pkRoot := priv[3*slhN : 4*slhN]

	var optRand [slhN]byte
	if deterministic {
		copy(optRand[:], pkSeed)
	} else if _, err := rand.Read(optRand[:]); err != nil {
		return nil, err
	}

	sig := make([]byte, SLHDSASignatureSize)
	slhPRFMsg(skPRF, optRand[:], msgPrime, sig[:slhN])

	var digest [slhM]byte
	slhHMsg(sig[:slhN], pkSeed, pkRoot, msgPrime, digest[:])
	md, idxTree, idxLeaf := splitDigest(digest[:])

	var adrs slhAdrs
	adrs.setTree(idxTree)
	adrs.setTypeAndClear(adrsForsTree)
	adrs.setKeyPair(idxLeaf)

	forsLen := slhK * (1 + slhA) * slhN
	forsSig := sig[slhN : slhN+forsLen]
	forsSign(md, skSeed, pkSeed, &adrs, forsSig)

	var forsPK [slhN]byte
	forsPKFromSig(forsSig, md, pkSeed, &adrs, forsPK[:])

	htSign(forsPK[:], skSeed, pkSeed, idxTree, idxLeaf, sig[slhN+forsLen:])
	return sig, nil
}

// SLHDSAVerify verifies a pure FIPS 205 SLH-DSA-SHAKE-128f signature strictly.
func SLHDSAVerify(pub, msg, ctx, sig []byte) bool {
	if len(pub) != SLHDSAPublicKeySize || len(sig) != SLHDSASignatureSize {
		return false
	}
	msgPrime, err := buildMsgPrime(ctx, msg)
	if err != nil {
		return false
	}
	pkSeed := pub[:slhN]
	pkRoot := pub[slhN:]
	r := sig[:slhN]

	var digest [slhM]byte
	slhHMsg(r, pkSeed, pkRoot, msgPrime, digest[:])
	md, idxTree, idxLeaf := splitDigest(digest[:])

	var adrs slhAdrs
	adrs.setTree(idxTree)
	adrs.setTypeAndClear(adrsForsTree)
	adrs.setKeyPair(idxLeaf)

	forsLen := slhK * (1 + slhA) * slhN
	forsSig := sig[slhN : slhN+forsLen]
	var forsPK [slhN]byte
	forsPKFromSig(forsSig, md, pkSeed, &adrs, forsPK[:])

	return htVerify(forsPK[:], sig[slhN+forsLen:], pkSeed, idxTree, idxLeaf, pkRoot)
}
