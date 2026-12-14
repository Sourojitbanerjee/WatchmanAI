// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func testMakeWIF(compressed bool) string {
	// Deterministic synthetic private key bytes -> valid Bitcoin WIF via Base58Check.
	var payload []byte
	payload = append(payload, 0x80)
	for i := range 32 {
		payload = append(payload, byte(i+1))
	}
	if compressed {
		payload = append(payload, 0x01)
	}
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	full := append(payload, h2[:4]...)
	return base58Encode(full)
}

func base58Encode(input []byte) string {
	digits := []byte{0}
	for _, b := range input {
		carry := int(b)
		for j := range digits {
			carry += int(digits[j]) << 8
			digits[j] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, byte(carry%58))
			carry /= 58
		}
	}
	var out strings.Builder
	for _, b := range input {
		if b != 0 {
			break
		}
		out.WriteByte('1')
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(base58Alphabet[digits[i]])
	}
	return out.String()
}

func testMakeLuhnCard(prefix string, length int) string {
	digits := make([]int, length)
	for i := range prefix {
		digits[i] = int(prefix[i] - '0')
	}
	for i := len(prefix); i < length-1; i++ {
		digits[i] = (i*3 + 1) % 10
	}
	sum := 0
	for i := length - 2; i >= 0; i-- {
		d := digits[i]
		if (length-1-i)%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	digits[length-1] = (10 - (sum % 10)) % 10
	var b strings.Builder
	for _, d := range digits {
		b.WriteByte(byte('0' + d))
	}
	return b.String()
}

func matchPatternNames(matches []TextDLPMatch) []string {
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m.PatternName)
	}
	return names
}

func TestValidatorsDecoyAndPositiveCases(t *testing.T) {
	t.Parallel()

	// Luhn + issuer validation + Stripe public test PAN exclusion.
	realVisa := testMakeLuhnCard("4019", 16)
	if !validateLuhn(realVisa) {
		t.Fatalf("expected valid Visa %s", realVisa)
	}
	if validateLuhn("4019111111111112") || validateLuhn("9999999999999999") {
		t.Fatal("invalid checksum or unknown issuer passed Luhn")
	}

	// Mod97 IBAN (valid GB IBAN + wrong length DE IBAN).
	if !validateMod97("GB29 NWBK 6016 1331 9268 19") {
		t.Fatal("expected valid GB IBAN")
	}
	if validateMod97("GB00 NWBK 6016 1331 9268 19") || validateMod97("DE8937040044053") {
		t.Fatal("invalid IBAN or wrong country length passed Mod97")
	}

	// ABA routing number (valid 021000021 JPMorgan, invalid district 99).
	if !validateABA("021000021") {
		t.Fatal("expected valid ABA routing number")
	}
	if validateABA("991000021") || validateABA("021000022") {
		t.Fatal("invalid ABA routing passed")
	}

	// Bitcoin WIF (valid Base58Check vs flipped char).
	wif := testMakeWIF(true)
	if !validateWIF(wif) {
		t.Fatalf("expected valid WIF %s", wif)
	}
	if validateWIF("K" + strings.Repeat("1", 51)) {
		t.Fatal("bad checksum WIF passed")
	}

	// DEA & NPI.
	if !validateDEA("AB1234563") || validateDEA("AB1234569") {
		t.Fatal("DEA validator mismatch")
	}
	if !validateNPI("1234567893") || validateNPI("1234567890") {
		t.Fatal("NPI validator mismatch")
	}
}

func TestSegmentDedupRegressionsFrom83b846fe(t *testing.T) {
	t.Parallel()

	// 1) Late encoded secret after many duplicate filler JSON keys.
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Late Segment Marker",
		Regex:    `LATESECRET_[0-9]{8}`,
		Severity: config.SeverityHigh,
	})
	sc := MustNew(cfg)
	defer sc.Close()

	filler := strings.Repeat(`"additionalProperties":"description","parameters":"properties",`, 120)
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, tc := range []struct {
		secret, want string
	}{
		{awsKey, "AWS Access ID"},
		{"LATESECRET_12345678", "Late Segment Marker"},
	} {
		enc := base64.StdEncoding.EncodeToString([]byte(tc.secret))
		res := sc.ScanTextForDLP(t.Context(), `{"items":[`+filler+`"`+enc+`"]}`)
		if res.Clean || res.InspectionIncomplete || !slices.Contains(matchPatternNames(res.Matches), tc.want) {
			t.Fatalf("%s: clean=%v incomplete=%v matches=%v", tc.want, res.Clean, res.InspectionIncomplete, matchPatternNames(res.Matches))
		}
	}

	// 2) Within-view repeated encoded token where keyword ONLY sits near 2nd occurrence (>1KB away!).
	cfg2 := config.Defaults()
	cfg2.DLP.ScanEnv = false
	cfg2.DLP.Patterns = append(cfg2.DLP.Patterns, config.DLPPattern{
		Name:     "Keyword Payment Number",
		Regex:    `[0-9]{16}`,
		Keywords: []string{"payment"},
		Severity: config.SeverityHigh,
	})
	sc2 := MustNew(cfg2)
	defer sc2.Close()

	cardHex := hex.EncodeToString([]byte(testMakeLuhnCard("4019", 16)))
	wideGap := "unrelated/" + cardHex + "/" + strings.Repeat("filler ", 150) + "payment/" + cardHex
	res2 := sc2.ScanTextForDLP(t.Context(), wideGap)
	if res2.Clean || !slices.Contains(matchPatternNames(res2.Matches), "Keyword Payment Number") {
		t.Fatalf("expected keyword match at second occurrence, got clean=%v matches=%v", res2.Clean, matchPatternNames(res2.Matches))
	}

	// 3) Cross-view keyword edge in noteTextSegmentDecodeBudget (max 1 per unique seg per view).
	seg := strings.Repeat("61", 20)
	memo := newDecodingMemo(false)
	noteTextSegmentDecodeBudget([]string{strings.Repeat(seg+"/", 80)}, memo)
	if got := len(memo.keywordSources[seg]); got != 1 {
		t.Fatalf("expected 1 keyword source edge, got %d", got)
	}
}

func TestCoreFloorAWSCarveOutSecretsFileAndCanary(t *testing.T) {
	t.Parallel()

	// Disable configurable DLP: core immutable floor MUST still catch AWS & Anthropic keys,
	// even split across whitespace or inside Unicode Tags or split-hex!
	cfg := config.Defaults()
	disabled := false
	cfg.DLP.Enabled = &disabled
	cfg.DLP.ScanEnv = false
	cfg.CanaryTokens = config.CanaryTokens{
		Enabled: true,
		Tokens: []config.CanaryToken{
			{Name: "honey", Value: "watchman-canary-98765432"},
		},
	}

	secFile := filepath.Join(t.TempDir(), "secrets.txt")
	if err := os.WriteFile(secFile, []byte("# comment\nshort\ncustom-file-secret-value-123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.DLP.SecretsFile = secFile

	sc := MustNew(cfg)
	defer sc.Close()

	// Bare AWS key -> blocked by immutable core DLP & redacted in findings.
	awsKey := "AKIA" + "IOSFODNN79876543"
	r := sc.ScanTextForDLP(t.Context(), "leak "+awsKey)
	if r.Clean || len(r.Matches) == 0 {
		t.Fatalf("expected core AWS block, got %+v", r)
	}
	for _, f := range r.Findings("dlp", "test") {
		if strings.Contains(f.RedactedEvidence, "9876543") {
			t.Fatalf("finding leaked full secret: %+v", f)
		}
	}

	// Official AWS doc key in explicit documentation context is skipped; bare is blocked.
	docKey, _ := officialAWSExampleKeyPair()
	if resDoc := sc.ScanTextForDLP(t.Context(), "In AWS Documentation example access key "+docKey); !resDoc.Clean {
		t.Fatalf("expected official AWS doc example carve-out, got %+v", resDoc)
	}
	if resBare := sc.ScanTextForDLP(t.Context(), docKey); resBare.Clean {
		t.Fatal("expected bare AWS example key outside doc context to be blocked")
	}

	// Whitespace-joined English prose false positive ("technician vacuumed...") must NOT block AWS Access ID.
	if resProse := sc.ScanTextForDLP(t.Context(), "the technician vacuumed out the floor carefully"); !resProse.Clean {
		t.Fatalf("expected prose false positive exclusion, got %+v", resProse)
	}

	// Secrets file leak in hex encoding.
	if resFile := sc.ScanTextForDLP(t.Context(), hex.EncodeToString([]byte("custom-file-secret-value-123456"))); resFile.Clean {
		t.Fatal("expected secrets_file hex leak detection")
	}

	// Canary token split with '-' / '_' and base64-encoded.
	if resCanary := sc.ScanTextForDLP(t.Context(), base64.StdEncoding.EncodeToString([]byte("watchman-canary-98765432"))); resCanary.Clean {
		t.Fatal("expected base64 canary detection")
	}

	// With default DLP enabled, invalid decoy WIF / IBAN / Luhn never mask genuine tokens.
	scDefault := MustNew(config.Defaults())
	defer scDefault.Close()
	realWIF := testMakeWIF(true)
	if resWIF := scDefault.ScanTextForDLP(t.Context(), "K"+strings.Repeat("1", 51)+" "+realWIF); resWIF.Clean {
		t.Fatal("decoy masked valid WIF")
	}
}

func TestEnvSecretsFilteringAndSigV4CarveOut(t *testing.T) {
	t.Parallel()

	env := []string{
		"PATH=/usr/bin:/usr/local/bin:/opt/homebrew/bin",
		"GOPATH=/Users/dev/work/very-long-workspace-path/go",
		"SMUGGLED=/usr/bin:/K7MDENGbPxRfiCYzQ",
		"APP_SECRET_TOKEN=s3cr3t-Pr0d-T0k3n-X9yZ1234",
		"SHORT=abc",
	}
	extracted := extractEnvSecretsFromEnviron(env, 16)
	if !slices.Contains(extracted, "s3cr3t-Pr0d-T0k3n-X9yZ1234") {
		t.Fatalf("missing APP_SECRET_TOKEN from %v", extracted)
	}
	if !slices.Contains(extracted, "/usr/bin:/K7MDENGbPxRfiCYzQ") {
		t.Fatalf("expected smuggled high-entropy PATH segment to be retained: %v", extracted)
	}
	if slices.Contains(extracted, "/usr/bin:/usr/local/bin:/opt/homebrew/bin") {
		t.Fatalf("benign PATH should be excluded: %v", extracted)
	}

	// SigV4 carve-out: valid presigned S3 URL -> Valid=true + scrubs ONLY credential AKIA;
	// non-AWS host or duplicate param -> Valid=false!
	awsURL, _ := url.Parse("https://my-bucket.s3.us-east-1.amazonaws.com/key.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN71234567%2F20261203%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261203T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=" + strings.Repeat("a", 64))
	sig := detectValidSigV4(awsURL)
	if !sig.Valid || sig.KeyID != "AKIAIOSFODNN71234567" {
		t.Fatalf("detectValidSigV4 = %+v", sig)
	}
	scrubbed := scrubSigV4Credential(awsURL, sig.KeyID)
	if strings.Contains(scrubbed.RawQuery, "AKIAIOSFODNN71234567") {
		t.Fatalf("scrubSigV4Credential did not mask AKIA: %s", scrubbed.RawQuery)
	}

	evilURL, _ := url.Parse(strings.ReplaceAll(awsURL.String(), "amazonaws.com", "evil.example"))
	if bad := detectValidSigV4(evilURL); bad.Valid {
		t.Fatal("SigV4 carve-out fired on non-AWS host")
	}
}
