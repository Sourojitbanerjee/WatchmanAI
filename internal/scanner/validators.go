// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"regexp"
	"strings"
	"unicode"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// DLPValidators maps validator names from config.DLPPattern.Validator to
// post-match structure and checksum checks.
var DLPValidators = map[string]func(string) bool{
	config.ValidatorLuhn:        validateLuhn,
	config.ValidatorMod97:       validateMod97,
	config.ValidatorABA:         validateABA,
	config.ValidatorWIF:         validateWIF,
	config.ValidatorDEA:         validateDEA,
	config.ValidatorNPI:         validateNPI,
	config.ValidatorBech32:      validateBech32Address,
	config.ValidatorBase58Check: validateBase58Address,
	config.ValidatorEIP55:       validateEthereumAddress,
	config.ValidatorSolana:      validateSolanaAddress,
}

var (
	strictAWSAccessIDRe = regexp.MustCompile(`(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16,}`)
	awsCredentialOnlyRe = regexp.MustCompile(`(?i)(AKIA|ASIA)[A-Z0-9]{16}`)
	deaTokenRE          = regexp.MustCompile(`(?i)\b[A-Z][A-Z9][0-9]{7}\b`)
	wifRegexAnchored    = regexp.MustCompile(config.BitcoinWIFRegex)
)

var awsIDPrefixes = [...]string{"AKIA", "A3T", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASIA"}

const awsIDTailMin = 16

func builtinDLPValidatorForRegex(re string) func(string) bool {
	if re == config.AWSAccessIDRegex {
		return validateAWSAccessIDCandidate
	}
	return nil
}

func builtinDLPJoinedValidatorForRegex(re string) func(string, int, int, string, []int) bool {
	if re == config.AWSAccessIDRegex {
		return validateAWSAccessIDJoined
	}
	return nil
}

func validateAWSAccessIDCandidate(candidate string) bool {
	if strictAWSAccessIDRe.MatchString(candidate) || !containsASCIILower(candidate) {
		return true
	}
	return awsCredentialOnlyRe.MatchString(candidate)
}

func containsASCIILower(s string) bool {
	for i := range len(s) {
		if s[i] >= 'a' && s[i] <= 'z' {
			return true
		}
	}
	return false
}

func validateAWSAccessIDJoined(joined string, start, end int, source string, offsets []int) bool {
	if start < 0 || end > len(joined) || start >= end || end > len(offsets) {
		return true
	}
	for i := start; i < end; i++ {
		if joined[i]|0x20 != 'a' {
			continue
		}
		for _, prefix := range awsIDPrefixes {
			n := len(prefix) + awsIDTailMin
			if i+n > end || !strings.EqualFold(joined[i:i+len(prefix)], prefix) {
				continue
			}
			upperCred := prefix == "AKIA" || prefix == "ASIA"
			if awsJoinedWindowAllowed(joined[i:i+n], prefix, upperCred && joined[i:i+len(prefix)] == prefix) &&
				(prefix == "AKIA" || prefix == "ASIA" || awsJoinedStartAllowed(source, offsets[i], joined[i])) {
				return true
			}
		}
	}
	return false
}

func awsJoinedWindowAllowed(window, prefix string, mixedCaseOK bool) bool {
	var upper, lower bool
	for j := range len(window) {
		b := window[j]
		switch {
		case b >= 'A' && b <= 'Z':
			upper = true
		case b >= 'a' && b <= 'z':
			lower = true
		case b >= '0' && b <= '9':
		default:
			return false
		}
	}
	if upper && lower && !mixedCaseOK {
		return false
	}
	if lower && prefix != "AKIA" && prefix != "ASIA" {
		return false
	}
	return true
}

func awsJoinedStartAllowed(source string, at int, first byte) bool {
	if at <= 0 || at > len(source) {
		return true
	}
	prev := source[at-1]
	isUpper := first >= 'A' && first <= 'Z'
	switch {
	case prev >= 'A' && prev <= 'Z':
		return !isUpper
	case prev >= 'a' && prev <= 'z':
		return isUpper
	}
	return true
}

const (
	minCardDigits = 14
	maxCardDigits = 19
)

var publicTestPANs = map[string]struct{}{
	"4242424242424242": {}, "4000056655665556": {}, "5555555555554444": {},
	"2223003122003222": {}, "5200828282828210": {}, "5105105105105100": {},
	"378282246310005": {}, "371449635398431": {}, "6011111111111117": {},
	"6011000990139424": {}, "6011981111111113": {}, "3056930009020004": {},
	"36227206271667": {}, "6555900000604105": {}, "3566002020360505": {},
	"6200000000000005": {}, "6200000000000047": {}, "6205500000000000004": {},
}

func isPublicTestPAN(digits string) bool {
	_, ok := publicTestPANs[digits]
	return ok
}

func validateLuhn(s string) bool {
	var digits [maxCardDigits]byte
	n := 0
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		if n >= len(digits) {
			return false
		}
		digits[n] = s[i] - '0'
		n++
	}
	return validCardDigits(digits[:n])
}

func validCardDigits(digits []byte) bool {
	n := len(digits)
	if n < minCardDigits || !validCardIssuer(digits, n) {
		return false
	}
	sum := 0
	for i := n - 1; i >= 0; i-- {
		d := int(digits[i])
		if (n-i)%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func validCardIssuer(digits []byte, n int) bool {
	if n < minCardDigits || len(digits) < n {
		return false
	}
	prefix4 := int(digits[0])*1000 + int(digits[1])*100 + int(digits[2])*10 + int(digits[3])
	prefix6 := prefix4*100 + int(digits[4])*10 + int(digits[5])
	if n >= 16 && n <= 19 {
		switch prefix4 {
		case 5018, 5020, 5038, 5893, 6304, 6759, 6761, 6762, 6763:
			return true
		}
	}
	if n == 16 && prefix4 >= 2200 && prefix4 <= 2204 {
		return true
	}
	if digits[0] == 8 && digits[1] == 1 {
		return n == 16
	}
	if digits[0] == 6 && digits[1] == 2 {
		return n >= 16 && n <= 19
	}
	switch digits[0] {
	case 4:
		return n == 16 || n == 19
	case 5:
		return digits[1] >= 1 && digits[1] <= 5 && n == 16
	case 3:
		if n == 16 && (digits[1] == 6 || digits[1] >= 8) {
			return true
		}
		if n == 14 && (prefix4 >= 3000 && prefix4 <= 3059 || prefix4 == 3095 || digits[1] == 6 || digits[1] >= 8) {
			return true
		}
		if digits[1] == 4 || digits[1] == 7 {
			return n == 15
		}
		return prefix4 >= 3528 && prefix4 <= 3589 && n >= 16 && n <= 19
	case 6:
		if prefix4 == 6011 || (prefix4 >= 6440 && prefix4 <= 6499) ||
			(prefix6 >= 622126 && prefix6 <= 622925) || digits[1] == 5 {
			return n == 16 || n == 19
		}
	case 2:
		return prefix4 >= 2221 && prefix4 <= 2720 && n == 16
	}
	return false
}

var ibanCountryLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28,
	"BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27,
	"BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
	"CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28,
	"EE": 20, "EG": 29, "ES": 24, "FI": 18, "FK": 18,
	"FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
	"GL": 18, "GR": 27, "GT": 28, "HN": 28, "HR": 21, "HU": 28,
	"IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27,
	"JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
	"LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25,
	"MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20,
	"MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18,
	"NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29,
	"PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33,
	"SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19,
	"SK": 24, "SM": 27, "SN": 28, "SO": 23, "ST": 25,
	"SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29,
	"VA": 22, "VG": 24, "XK": 20, "YE": 30,
}

func validateMod97(s string) bool {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return unicode.ToUpper(r)
	}, s)
	n := len(cleaned)
	if n < 15 || n > 34 {
		return false
	}
	if !isASCIILetter(cleaned[0]) || !isASCIILetter(cleaned[1]) ||
		!isASCIIDigit(cleaned[2]) || !isASCIIDigit(cleaned[3]) {
		return false
	}
	expectedLen, ok := ibanCountryLengths[cleaned[:2]]
	if !ok || n != expectedLen {
		return false
	}
	rearranged := cleaned[4:] + cleaned[:4]
	rem := 0
	for i := range len(rearranged) {
		c := rearranged[i]
		switch {
		case isASCIIDigit(c):
			rem = (rem*10 + int(c-'0')) % 97
		case isASCIILetter(c):
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

func validateABA(s string) bool {
	var digits [9]byte
	n := 0
	for i := range len(s) {
		if isASCIIDigit(s[i]) {
			if n >= 9 {
				return false
			}
			digits[n] = s[i] - '0'
			n++
		}
	}
	if n != 9 {
		return false
	}
	prefix := int(digits[0])*10 + int(digits[1])
	validPrefix := prefix <= 12 || (prefix >= 21 && prefix <= 32) || (prefix >= 61 && prefix <= 72) || prefix == 80
	if !validPrefix {
		return false
	}
	weights := [9]int{3, 7, 1, 3, 7, 1, 3, 7, 1}
	sum := 0
	for i := range 9 {
		sum += int(digits[i]) * weights[i]
	}
	return sum%10 == 0
}

const (
	wifUncompressedLen = 51
	wifCompressedLen   = 52
	base58Alphabet     = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

var base58Digit = func() (digits [256]int8) {
	for i := range digits {
		digits[i] = -1
	}
	for i := range len(base58Alphabet) {
		digits[base58Alphabet[i]] = int8(i)
	}
	return digits
}()

func validateWIF(s string) bool {
	if ok, canonical := validateCanonicalWIF(s); canonical {
		return ok
	}
	payload, version, err := base58CheckDecode(s)
	if err != nil || version != 0x80 {
		return false
	}
	return len(payload) == 32 || (len(payload) == 33 && payload[32] == 0x01)
}

func validateCanonicalWIF(s string) (ok, canonical bool) {
	switch {
	case len(s) == wifUncompressedLen && s[0] == '5':
	case len(s) == wifCompressedLen && (s[0] == 'K' || s[0] == 'L'):
	default:
		return false, false
	}
	var limbs [10]uint32
	for i := range len(s) {
		digit := base58Digit[s[i]]
		if digit < 0 {
			return false, true
		}
		carry := uint64(digit)
		for j := len(limbs) - 1; j >= 0; j-- {
			x := uint64(limbs[j])*58 + carry
			limbs[j] = uint32(x)
			carry = x >> 32
		}
	}
	var buf [40]byte
	for j, limb := range limbs {
		binary.BigEndian.PutUint32(buf[4*j:], limb)
	}
	first := 0
	for first < len(buf) && buf[first] == 0 {
		first++
	}
	decoded := buf[first:]
	switch {
	case len(decoded) == 37 && decoded[0] == 0x80:
	case len(decoded) == 38 && decoded[0] == 0x80 && decoded[33] == 0x01:
	default:
		return false, true
	}
	body, checksum := decoded[:len(decoded)-4], decoded[len(decoded)-4:]
	h1 := sha256.Sum256(body)
	h2 := sha256.Sum256(h1[:])
	return h2[0] == checksum[0] && h2[1] == checksum[1] && h2[2] == checksum[2] && h2[3] == checksum[3], true
}

func base58CheckDecode(s string) (payload []byte, version byte, err error) {
	if s == "" {
		return nil, 0, errors.New("empty base58 string")
	}
	raw := make([]byte, 0, len(s))
	for i := range len(s) {
		d := base58Digit[s[i]]
		if d < 0 {
			return nil, 0, errors.New("invalid base58 character")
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
	decoded := append(make([]byte, leadingZeros), raw...)
	if len(decoded) < 5 {
		return nil, 0, errors.New("base58check too short")
	}
	body, checksum := decoded[:len(decoded)-4], decoded[len(decoded)-4:]
	h1 := sha256.Sum256(body)
	h2 := sha256.Sum256(h1[:])
	if h2[0] != checksum[0] || h2[1] != checksum[1] || h2[2] != checksum[2] || h2[3] != checksum[3] {
		return nil, 0, errors.New("base58check checksum mismatch")
	}
	return body[1:], body[0], nil
}

func validateDEA(s string) bool {
	for _, loc := range deaTokenRE.FindAllStringIndex(s, -1) {
		token := s[loc[0]:loc[1]]
		if len(token) != 9 {
			continue
		}
		sum := int(token[2]-'0') + int(token[4]-'0') + int(token[6]-'0') +
			2*(int(token[3]-'0')+int(token[5]-'0')+int(token[7]-'0'))
		if sum%10 == int(token[8]-'0') {
			return true
		}
	}
	return false
}

func validateNPI(s string) bool {
	var digits [10]byte
	n := 0
	for i := range len(s) {
		if !isASCIIDigit(s[i]) {
			continue
		}
		if n == len(digits) {
			return false
		}
		digits[n] = s[i] - '0'
		n++
	}
	if n != len(digits) {
		return false
	}
	sum := 24
	for i, digit := range digits {
		d := int(digit)
		if i%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func isASCIILetter(c byte) bool { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') }
func isASCIIDigit(c byte) bool  { return c >= '0' && c <= '9' }
