// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/hex"
	"errors"
	"strings"
)

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// validateBech32Address validates Bitcoin SegWit addresses (bc1/tb1) using
// BIP-173 (v0, bech32) and BIP-350 (v1+, bech32m) checksums and program length rules.
func validateBech32Address(s string) bool {
	lower := strings.ToLower(s)
	if lower != s && strings.ToUpper(s) != s {
		return false
	}
	pos := strings.LastIndexByte(lower, '1')
	if pos < 1 || pos+7 > len(lower) {
		return false
	}
	hrp := lower[:pos]
	if hrp != "bc" && hrp != "tb" {
		return false
	}
	data := make([]byte, 0, len(lower)-pos-1)
	for i := pos + 1; i < len(lower); i++ {
		idx := strings.IndexByte(bech32Charset, lower[i])
		if idx < 0 {
			return false
		}
		data = append(data, byte(idx))
	}
	if len(data) < 7 {
		return false
	}
	witnessVersion := data[0]
	if witnessVersion > 16 {
		return false
	}
	const bech32Const = 1
	const bech32mConst = 0x2bc830a3
	want := uint32(bech32Const)
	if witnessVersion != 0 {
		want = bech32mConst
	}
	if bech32Polymod(bech32ExpandHRP(hrp), data) != want {
		return false
	}
	payload := data[1 : len(data)-6]
	program, err := convertBits(payload, 5, 8, false)
	if err != nil || len(program) < 2 || len(program) > 40 {
		return false
	}
	if witnessVersion == 0 && len(program) != 20 && len(program) != 32 {
		return false
	}
	return true
}

// validateEthereumAddress validates a 0x-prefixed 20-byte Ethereum address. Mixed-case
// input must match the EIP-55 Keccak-256 checksum. Uniform-case addresses
// (including all-digit and unchecksummed tool output) are accepted per EIP-55.
func validateEthereumAddress(s string) bool {
	if len(s) != 42 || (!strings.HasPrefix(s, "0x") && !strings.HasPrefix(s, "0X")) {
		return false
	}
	body := s[2:]
	if _, err := hex.DecodeString(body); err != nil {
		return false
	}
	hasUpper, hasLower := false, false
	for i := range len(body) {
		c := body[i]
		switch {
		case c >= 'A' && c <= 'F':
			hasUpper = true
		case c >= 'a' && c <= 'f':
			hasLower = true
		}
	}
	if !(hasUpper && hasLower) {
		return true
	}
	h := keccak256([]byte(strings.ToLower(body)))
	for i := range len(body) {
		c := body[i]
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			nibble := h[i/2] >> 4
			if i%2 == 1 {
				nibble = h[i/2] & 0x0f
			}
			wantUpper := nibble >= 8
			if (c >= 'A' && c <= 'F') != wantUpper {
				return false
			}
		}
	}
	return true
}

// validateSolanaAddress decodes a Base58 Solana public key and checks for
// exactly 32 bytes. Solana addresses have no checksum; callers should use
// keyword-scoped detection to limit false positives.
func validateSolanaAddress(s string) bool {
	if len(s) < 32 || len(s) > 44 {
		return false
	}
	raw := make([]byte, 0, len(s))
	for i := range len(s) {
		d := base58Digit[s[i]]
		if d < 0 {
			return false
		}
		carry := int(d)
		for j := len(raw) - 1; j >= 0; j-- {
			carry += 58 * int(raw[j])
			raw[j] = byte(carry)
			carry >>= 8
		}
		for carry > 0 {
			raw = append([]byte{byte(carry)}, raw...)
			carry >>= 8
		}
	}
	leadingZeros := 0
	for leadingZeros < len(s) && s[leadingZeros] == '1' {
		leadingZeros++
	}
	return leadingZeros+len(raw) == 32
}

func bech32ExpandHRP(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := range len(hrp) {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := range len(hrp) {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Polymod(values []byte, data []byte) uint32 {
	const gen = 0x3b6a57b2
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}[i]
			}
		}
	}
	for _, v := range data {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}[i]
			}
		}
	}
	_ = gen
	return chk
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	maxv := uint32(1<<toBits) - 1
	out := make([]byte, 0, len(data)*int(fromBits)/int(toBits)+1)
	for _, v := range data {
		if uint32(v)>>fromBits != 0 {
			return nil, errors.New("invalid bit group")
		}
		acc = (acc << fromBits) | uint32(v)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad && bits > 0 {
		out = append(out, byte((acc<<(toBits-bits))&maxv))
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, errors.New("invalid padding")
	}
	return out, nil
}

// validateBase58Address validates Bitcoin P2PKH (version 0x00) and P2SH
// (version 0x05) addresses with full Base58Check checksum verification.
func validateBase58Address(s string) bool {
	if len(s) < 26 || len(s) > 35 {
		return false
	}
	payload, version, err := base58CheckDecode(s)
	if err != nil {
		return false
	}
	if version != 0x00 && version != 0x05 {
		return false
	}
	return len(payload) == 20
}
