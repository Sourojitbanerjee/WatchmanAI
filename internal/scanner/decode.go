// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package scanner implements Watchman's deterministic security detection engine:
// bounded multi-view decoding, URL/SSRF and DNS-rebinding analysis, DLP with
// checksum validators, env/file leak detection, SigV4 carve-out, canary tokens,
// and prompt-injection/response scanning.
package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"mime/quotedprintable"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

const (
	encodingPlain           = ""
	encodingUnicodeTags     = "unicode_tags"
	encodingHex             = "hex"
	encodingBase64          = "base64"
	encodingBase32          = "base32"
	encodingURL             = "url"
	encodingHTML            = "html_entity"
	encodingDecimal         = "decimal_character_codes"
	encodingOctal           = "octal_character_codes"
	encodingBinary          = "binary_character_codes"
	encodingQuotedPrintable = "quoted_printable"
	encodingJSONUnicode     = "json_unicode"
	encodingUTF16           = "utf16"
)

const (
	maxDecodeCandidates       = 4096
	maxDecodeTotalBytes       = 8 * 1024 * 1024
	maxDecodeRounds           = 16
	maxHTMLEntityDecodePasses = 16
	maxReassembledTokenLen    = 4096
	minSegmentDecodeLen       = 10
	minDecimalCodeRun         = 6
	defaultKeywordWindowBytes = 512
)

type decodedResult struct {
	text     string
	encoding string
}

type decodeMemoKey struct {
	text       string
	includeURL bool
}

// decodingMemo caches bounded multi-view decodes and tracks inspection
// completeness and per-view keyword source edges within a single scan.
type decodingMemo struct {
	inbound              bool
	inspectionIncomplete bool
	decoded              map[decodeMemoKey][]decodedResult
	normalized           map[string]string
	compactedSource      string
	compactedText        string
	compactedOffsets     []int
	keywordSources       map[string]map[string]struct{}
}

func newDecodingMemo(inbound bool) *decodingMemo {
	return &decodingMemo{
		inbound: inbound,
	}
}

func (m *decodingMemo) normalize(s string) string {
	if m == nil {
		return normalize.ForDLP(s)
	}
	if m.normalized == nil {
		m.normalized = make(map[string]string, 16)
	}
	if cached, ok := m.normalized[s]; ok {
		return cached
	}
	norm := normalize.ForDLP(s)
	if len(m.normalized) < maxDecodeCandidates && len(norm) <= maxReassembledTokenLen {
		m.normalized[s] = norm
	}
	return norm
}

func (m *decodingMemo) compactWhitespace(s string) (string, []int) {
	if m != nil && m.compactedSource == s {
		return m.compactedText, m.compactedOffsets
	}
	compacted, offsets := compactTextDLPWhitespaceWithOffsets(s)
	if m != nil && len(s) <= maxDecodeTotalBytes {
		m.compactedSource = s
		m.compactedText = compacted
		m.compactedOffsets = offsets
	}
	return compacted, offsets
}

func (m *decodingMemo) recordKeywordSource(seg, view string) {
	if m == nil || seg == "" || view == "" {
		return
	}
	if m.keywordSources == nil {
		m.keywordSources = make(map[string]map[string]struct{}, 16)
	}
	views, ok := m.keywordSources[seg]
	if !ok {
		if len(m.keywordSources) >= maxDecodeCandidates {
			return
		}
		views = make(map[string]struct{}, 2)
		m.keywordSources[seg] = views
	}
	views[view] = struct{}{}
}

func (m *decodingMemo) decode(s string, includeURL bool) []decodedResult {
	if s == "" {
		return nil
	}
	if m == nil {
		out, _ := decodeEncodingsBounded(s, includeURL, false)
		return out
	}
	key := decodeMemoKey{text: s, includeURL: includeURL}
	if m.decoded != nil {
		if cached, ok := m.decoded[key]; ok {
			return cached
		}
	}
	out, complete := decodeEncodingsBounded(s, includeURL, m.inbound)
	if !complete {
		m.inspectionIncomplete = true
	}
	if m.decoded == nil {
		m.decoded = make(map[decodeMemoKey][]decodedResult, 16)
	}
	if len(m.decoded) < maxDecodeCandidates && len(s) <= maxDecodeTotalBytes {
		m.decoded[key] = out
	}
	return out
}

// IterativeDecode applies up to maxDecodeRounds of partial form/query unescaping
// while leaving malformed percent escapes verbatim.
func IterativeDecode(s string) string {
	for range maxDecodeRounds {
		decoded := normalize.QueryUnescapePartial(s)
		if decoded == s {
			break
		}
		s = decoded
	}
	return s
}

func iterativePercentDecode(s string) string {
	for range maxDecodeRounds {
		decoded := normalize.PercentUnescapePartial(s)
		if decoded == s {
			break
		}
		s = decoded
	}
	return s
}

func decodeHTMLEntitiesChecked(s string) (string, bool) {
	if !strings.ContainsRune(s, '&') {
		return s, true
	}
	cur := s
	for i := range maxHTMLEntityDecodePasses {
		next := html.UnescapeString(cur)
		if next == cur {
			return cur, true
		}
		cur = next
		if i == maxHTMLEntityDecodePasses-1 {
			converged := html.UnescapeString(cur) == cur
			return cur, converged
		}
	}
	return cur, true
}

// decodeEncodingsBounded runs a two-phase BFS fixpoint decode over s while
// bounding both retained candidates and cumulative decoded bytes. Phase 1
// runs raw/hex/base64/base32/URL/Tags/JSON/character-code/UTF-16 transforms;
// Phase 2 expands HTML-entity-decoded roots with an isolated budget.
func decodeEncodingsBounded(s string, includeURL, inbound bool) ([]decodedResult, bool) {
	if s == "" {
		return nil, true
	}
	if inbound && len(s) > maxDecodeTotalBytes {
		return nil, false
	}

	out, phase1Complete := walkDecodeBFS([]decodedResult{{text: s, encoding: encodingPlain}}, s, includeURL, false)

	htmlRoots := make([]decodedResult, 0, 4)
	if strings.ContainsRune(s, '&') {
		if decoded, converged := decodeHTMLEntitiesChecked(s); decoded != s && decoded != "" {
			htmlRoots = append(htmlRoots, decodedResult{text: decoded, encoding: encodingHTML})
			if !converged {
				phase1Complete = false
			}
		}
	}
	for _, r := range out {
		if strings.ContainsRune(r.text, '&') {
			if decoded, converged := decodeHTMLEntitiesChecked(r.text); decoded != r.text && decoded != "" {
				htmlRoots = append(htmlRoots, decodedResult{text: decoded, encoding: encodingHTML})
				if !converged {
					phase1Complete = false
				}
			}
		}
	}

	if len(htmlRoots) == 0 {
		return out, phase1Complete
	}

	seen := make(map[string]struct{}, len(out)+2)
	seen[s] = struct{}{}
	for _, r := range out {
		seen[r.text] = struct{}{}
	}
	var filteredRoots []decodedResult
	for _, r := range htmlRoots {
		if _, dup := seen[r.text]; !dup {
			seen[r.text] = struct{}{}
			filteredRoots = append(filteredRoots, r)
		}
	}
	if len(filteredRoots) == 0 {
		return out, phase1Complete
	}

	htmlOut, phase2Complete := walkDecodeBFS(filteredRoots, "", includeURL, true)
	// Deduplicate across phase 1 and phase 2 while respecting overall cap.
	for _, r := range htmlOut {
		if len(out) >= maxDecodeCandidates*2 {
			phase2Complete = false
			break
		}
		out = append(out, r)
	}
	return out, phase1Complete && phase2Complete
}

func walkDecodeBFS(roots []decodedResult, skipInput string, includeURL, includeRootsInOut bool) ([]decodedResult, bool) {
	seen := make(map[string]struct{}, len(roots)+8)
	if skipInput != "" {
		seen[skipInput] = struct{}{}
	}
	var out []decodedResult
	var queue []string
	usedBytes := 0
	complete := true

	admit := func(res decodedResult) bool {
		if res.text == "" {
			return true
		}
		if _, exists := seen[res.text]; exists {
			return true
		}
		if len(out) >= maxDecodeCandidates || len(res.text) > maxDecodeTotalBytes-usedBytes {
			complete = false
			return false
		}
		seen[res.text] = struct{}{}
		usedBytes += len(res.text)
		out = append(out, res)
		queue = append(queue, res.text)
		return true
	}

	if includeRootsInOut {
		for _, r := range roots {
			if !admit(r) {
				return out, false
			}
		}
	} else {
		for _, r := range roots {
			if r.text != "" {
				queue = append(queue, r.text)
			}
		}
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		stepOut, stepComplete := decodeOnce(cur, includeURL)
		if !stepComplete {
			complete = false
		}
		for _, candidate := range stepOut {
			if !admit(candidate) {
				return out, false
			}
		}
	}
	return out, complete
}

func decodeOnce(s string, includeURL bool) ([]decodedResult, bool) {
	var out []decodedResult
	complete := true

	if decoded := normalize.DecodeTags(s); decoded != s && decoded != "" {
		out = append(out, decodedResult{text: decoded, encoding: encodingUnicodeTags})
	}
	out = appendTextEncodingViews(out, s)
	if normalize.ContainsTags(s) {
		stripped := normalize.StripZeroWidth(s)
		if stripped != s {
			out = appendTextEncodingViews(out, stripped)
		}
	}
	out = appendHexDecodes(out, s)
	out = appendBase64Decodes(out, s)
	out = appendBase32Decodes(out, s)
	out = appendUTF16Decodes(out, s)
	if len(s) >= 4 {
		archBudget := maxArchiveOutputBytes
		if peeled, ok := peelArchiveBytes([]byte(s), 0, &archBudget); !ok {
			complete = false
			out = append(out, peeled...)
		} else {
			out = append(out, peeled...)
		}
	}
	if decoded := normalize.DecodeJSONUnicodeEscapes(s); decoded != s && decoded != "" {
		out = append(out, decodedResult{text: decoded, encoding: encodingJSONUnicode})
	}
	if includeURL && !hasArchiveMagic([]byte(s)) && strings.ContainsAny(s, "%+") {
		decoded := IterativeDecode(s)
		if decoded != s && decoded != "" {
			if normalize.QueryUnescapePartial(decoded) != decoded {
				complete = false
			} else {
				out = append(out, decodedResult{text: decoded, encoding: encodingURL})
			}
		}
	}
	return out, complete
}

func appendHexDecodes(out []decodedResult, s string) []decodedResult {
	if len(s) >= 2 && isHexText(s) && len(s)%2 == 0 {
		if decoded, err := hex.DecodeString(s); err == nil && len(decoded) > 0 {
			out = append(out, decodedResult{text: string(decoded), encoding: encodingHex})
		}
	}
	if norm := normalizeHexToken(s); norm != "" {
		if decoded, err := hex.DecodeString(norm); err == nil && len(decoded) > 0 {
			out = append(out, decodedResult{text: string(decoded), encoding: encodingHex})
		}
	}
	return out
}

func normalizeHexToken(s string) string {
	var b strings.Builder
	hasSep := false
	for i := range len(s) {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			if b.Len() >= maxReassembledTokenLen {
				return ""
			}
			b.WriteByte(c)
		} else {
			hasSep = true
		}
	}
	if !hasSep || b.Len() < 4 || b.Len()%2 != 0 {
		return ""
	}
	return b.String()
}

func appendBase64Decodes(out []decodedResult, s string) []decodedResult {
	exactStd := false
	exactURL := false
	tryEnc := func(val string, enc *base64.Encoding) bool {
		if val == "" {
			return false
		}
		if decoded, err := enc.DecodeString(val); err == nil && len(decoded) > 0 {
			out = append(out, decodedResult{text: string(decoded), encoding: encodingBase64})
			return true
		}
		return false
	}

	if tryEnc(s, base64.StdEncoding) {
		exactStd = true
	}
	if !strings.ContainsRune(s, '=') {
		if tryEnc(s, base64.RawStdEncoding) {
			exactStd = true
		}
	}
	if strings.ContainsAny(s, "-_") {
		if tryEnc(s, base64.URLEncoding) {
			exactURL = true
		}
		if !strings.ContainsRune(s, '=') {
			if tryEnc(s, base64.RawURLEncoding) {
				exactURL = true
			}
		}
	}

	// Only run separator-stripping speculative normalizers when the exact
	// standard/URL decoding did not already succeed (otherwise '/' or '-'
	// gets stripped from a valid encoding and produces corrupted bytes).
	if !exactURL {
		if normStd := normalizeEncodedToken(s, encodedTokenBase64Std); normStd != "" {
			tryEnc(normStd, base64.StdEncoding)
			if !strings.ContainsRune(normStd, '=') {
				tryEnc(normStd, base64.RawStdEncoding)
			}
		}
	}
	if !exactStd {
		if normURL := normalizeEncodedToken(s, encodedTokenBase64URL); normURL != "" {
			tryEnc(normURL, base64.URLEncoding)
			if !strings.ContainsRune(normURL, '=') {
				tryEnc(normURL, base64.RawURLEncoding)
			}
		}
	}
	if !exactStd && !exactURL {
		if mixed := normalizeMixedBase64Token(s); mixed != "" {
			tryEnc(mixed, base64.StdEncoding)
			if !strings.ContainsRune(mixed, '=') {
				tryEnc(mixed, base64.RawStdEncoding)
			}
		}
	}
	return out
}

type encodedTokenKind uint8

const (
	encodedTokenBase64Std encodedTokenKind = iota
	encodedTokenBase64URL
	encodedTokenBase32
	encodedTokenBase32Hex
)

func isEncodedTokenByte(c byte, kind encodedTokenKind) bool {
	switch kind {
	case encodedTokenBase64Std:
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
	case encodedTokenBase64URL:
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '='
	case encodedTokenBase32:
		return (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7') || c == '='
	case encodedTokenBase32Hex:
		return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'V') || c == '='
	default:
		return false
	}
}

func normalizeEncodedToken(s string, kind encodedTokenKind) string {
	var b strings.Builder
	hasSep := false
	for i := range len(s) {
		c := s[i]
		if isEncodedTokenByte(c, kind) {
			if b.Len() >= maxReassembledTokenLen {
				return ""
			}
			b.WriteByte(c)
		} else {
			hasSep = true
		}
	}
	if !hasSep || b.Len() < 4 {
		return ""
	}
	return b.String()
}

func normalizeMixedBase64Token(s string) string {
	if !strings.ContainsAny(s, "-_") || !strings.ContainsAny(s, "+/") {
		return ""
	}
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		switch c {
		case '-':
			c = '+'
		case '_':
			c = '/'
		}
		if isEncodedTokenByte(c, encodedTokenBase64Std) {
			if b.Len() >= maxReassembledTokenLen {
				return ""
			}
			b.WriteByte(c)
		}
	}
	if b.Len() < 4 {
		return ""
	}
	return b.String()
}

var (
	rawBase32Std = base32.StdEncoding.WithPadding(base32.NoPadding)
	rawBase32Hex = base32.HexEncoding.WithPadding(base32.NoPadding)
)

func appendBase32Decodes(out []decodedResult, s string) []decodedResult {
	upper := normalize.ASCIIUpper(s)
	try := func(candidate string) {
		if candidate == "" {
			return
		}
		for _, enc := range []*base32.Encoding{base32.StdEncoding, rawBase32Std, base32.HexEncoding, rawBase32Hex} {
			if decoded, err := enc.DecodeString(candidate); err == nil && len(decoded) > 0 {
				out = append(out, decodedResult{text: string(decoded), encoding: encodingBase32})
			}
		}
	}
	try(upper)
	if norm := normalizeEncodedToken(upper, encodedTokenBase32); norm != "" {
		try(norm)
	}
	if normHex := normalizeEncodedToken(upper, encodedTokenBase32Hex); normHex != "" {
		try(normHex)
	}
	return out
}

func appendUTF16Decodes(out []decodedResult, s string) []decodedResult {
	b := []byte(s)
	if len(b) < 4 || len(b)%2 != 0 {
		return out
	}
	bigEndian := false
	hasBOM := false
	switch {
	case b[0] == 0xFF && b[1] == 0xFE:
		hasBOM = true
		b = b[2:]
	case b[0] == 0xFE && b[1] == 0xFF:
		hasBOM = true
		bigEndian = true
		b = b[2:]
	default:
		// Heuristic: alternating NUL bytes for UTF-16LE/BE ASCII without BOM.
		leNul, beNul := 0, 0
		pairs := min(len(b)/2, 64)
		for i := range pairs {
			hi, lo := b[2*i+1], b[2*i]
			if hi == 0 && lo >= 0x20 && lo <= 0x7E {
				leNul++
			}
			if lo == 0 && hi >= 0x20 && hi <= 0x7E {
				beNul++
			}
		}
		switch {
		case pairs >= 4 && leNul*4 >= pairs*3:
			bigEndian = false
		case pairs >= 4 && beNul*4 >= pairs*3:
			bigEndian = true
		default:
			return out
		}
	}
	if !hasBOM && len(b) < 8 {
		return out
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		if bigEndian {
			u16[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u16[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	decoded := string(utf16.Decode(u16))
	if decoded != "" && decoded != s {
		out = append(out, decodedResult{text: decoded, encoding: encodingUTF16})
	}
	return out
}

func appendTextEncodingViews(out []decodedResult, s string) []decodedResult {
	if hasCharacterCodeRun(s) {
		if d := decodeCharacterCodes(s, 10, ""); d != "" && d != s {
			out = append(out, decodedResult{text: d, encoding: encodingDecimal})
		}
		if strings.Contains(s, "0o") || strings.Contains(s, "0O") {
			if d := decodeCharacterCodes(s, 8, "0o"); d != "" && d != s {
				out = append(out, decodedResult{text: d, encoding: encodingOctal})
			}
		}
		if strings.Contains(s, "0b") || strings.Contains(s, "0B") {
			if d := decodeCharacterCodes(s, 2, "0b"); d != "" && d != s {
				out = append(out, decodedResult{text: d, encoding: encodingBinary})
			}
		}
	}
	if strings.ContainsRune(s, '=') {
		r := quotedprintable.NewReader(strings.NewReader(s))
		if decodedBytes, err := io.ReadAll(io.LimitReader(r, maxDecodeTotalBytes)); err == nil && len(decodedBytes) > 0 {
			decoded := string(decodedBytes)
			if decoded != s && utf8.ValidString(decoded) && isPrintableText(decodedBytes) {
				out = append(out, decodedResult{text: decoded, encoding: encodingQuotedPrintable})
			}
		}
	}
	return out
}

func characterCodeSeparator(r rune) bool {
	return unicode.IsSpace(r) || r == ',' || r == ';' || r == '[' || r == ']' || r == '(' || r == ')'
}

func hasCharacterCodeRun(s string) bool {
	digits := 0
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
			if digits >= minDecimalCodeRun {
				return true
			}
		}
	}
	return false
}

func decodeCharacterCodes(s string, base int, prefix string) string {
	fields := strings.FieldsFunc(s, characterCodeSeparator)
	if len(fields) < minDecimalCodeRun {
		return ""
	}
	var bestRun []byte
	var cur []byte
	flush := func() {
		if len(cur) >= minDecimalCodeRun && isPrintableText(cur) && len(cur) > len(bestRun) {
			bestRun = append([]byte(nil), cur...)
		}
		cur = cur[:0]
	}
	for _, f := range fields {
		raw := f
		if prefix != "" {
			if len(raw) <= len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
				flush()
				continue
			}
			raw = raw[len(prefix):]
		}
		val, err := strconv.ParseUint(raw, base, 8)
		if err != nil {
			flush()
			continue
		}
		cur = append(cur, byte(val))
	}
	flush()
	if len(bestRun) == 0 {
		return ""
	}
	return string(bestRun)
}

func isPrintableText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
		if r == 0x7F {
			return false
		}
	}
	return true
}

// compactTextDLPWhitespaceWithOffsets strips ASCII/Unicode whitespace while
// returning a map from compacted byte index -> source byte index.
func compactTextDLPWhitespaceWithOffsets(text string) (string, []int) {
	if !strings.ContainsFunc(text, unicode.IsSpace) {
		return text, nil
	}
	var b strings.Builder
	b.Grow(len(text))
	offsets := make([]int, 0, len(text))
	for i := 0; i < len(text); {
		r, width := utf8.DecodeRuneInString(text[i:])
		if width <= 0 {
			width = 1
		}
		if unicode.IsSpace(r) {
			i += width
			continue
		}
		encoded := text[i : i+width]
		for j := 0; j < width; j++ {
			offsets = append(offsets, i+j)
		}
		b.WriteString(encoded)
		i += width
	}
	if b.Len() == len(text) {
		return text, nil
	}
	offsets = append(offsets, len(text))
	return b.String(), offsets
}

func isTextDLPEncodingDelimiter(r rune) bool {
	switch r {
	case '/', '?', '&', '=', ' ', '\n', '\r', '\t',
		'"', '\'', '`', '{', '}', '[', ']', '(', ')', '<', '>',
		':', ',', ';':
		return true
	default:
		return false
	}
}

func isURLFragmentDelimiter(r rune) bool {
	return r == '#'
}

func walkDelimitedTextSpans(text string, delimiter func(rune) bool, visit func(int, int) bool) bool {
	start := -1
	for at, r := range text {
		if delimiter(r) {
			if start >= 0 && !visit(start, at) {
				return false
			}
			start = -1
		} else if start < 0 {
			start = at
		}
	}
	return start < 0 || visit(start, len(text))
}

// walkTextDLPSegments splits text on delimiter punctuation and URL fragment '#'.
func walkTextDLPSegments(text string, visit func(segment string, start int) bool) {
	emit := func(start, end int) bool {
		seg := text[start:end]
		if !visit(seg, start) {
			return false
		}
		if !strings.ContainsRune(seg, '#') {
			return true
		}
		seen := make(map[string]struct{}, 4)
		return walkDelimitedTextSpans(seg, isURLFragmentDelimiter, func(a, z int) bool {
			piece := seg[a:z]
			if _, ok := seen[piece]; ok {
				return true
			}
			seen[piece] = struct{}{}
			return visit(piece, start+a)
		})
	}
	walkDelimitedTextSpans(text, isTextDLPEncodingDelimiter, emit)
}

func textDLPSegments(text string) []string {
	var segs []string
	walkTextDLPSegments(text, func(seg string, _ int) bool {
		segs = append(segs, seg)
		return true
	})
	return segs
}

func textDLPFlatSegments(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		return isTextDLPEncodingDelimiter(r) || isURLFragmentDelimiter(r)
	})
}

func isHexText(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func adjacentHexRuns(segments []string) []string {
	var runs []string
	var b strings.Builder
	count := 0
	flush := func() {
		if count > 1 {
			runs = append(runs, b.String())
		}
		b.Reset()
		count = 0
	}
	for _, seg := range segments {
		if !isHexText(seg) {
			flush()
			continue
		}
		b.WriteString(seg)
		count++
	}
	flush()
	return runs
}

// walkUniqueTextSegments performs per-view segment deduplication while ensuring
// short/non-matching clean segments are skipped on subsequent repeats without
// suppressing matched segments or cross-view keyword observations.
func walkUniqueTextSegments(text string, memo *decodingMemo, viewLabel string, visit func(seg string, start int) (matched bool, stop bool)) {
	seenClean := make(map[string]struct{}, 64)
	walkTextDLPSegments(text, func(seg string, start int) bool {
		if _, dup := seenClean[seg]; dup {
			return true
		}
		memo.recordKeywordSource(seg, viewLabel)
		if len(seg) < minSegmentDecodeLen {
			seenClean[seg] = struct{}{}
			return true
		}
		matched, stop := visit(seg, start)
		if !matched {
			seenClean[seg] = struct{}{}
		}
		return !stop
	})
}

// noteTextSegmentDecodeBudget exercises bounded decoding for every unique
// segment in each view so inspection completeness accounting covers large documents.
func noteTextSegmentDecodeBudget(views []string, memo *decodingMemo) {
	if memo == nil || memo.inbound {
		return
	}
	for _, view := range views {
		seen := make(map[string]struct{}, 64)
		walkTextDLPSegments(view, func(seg string, _ int) bool {
			if _, dup := seen[seg]; dup {
				return true
			}
			memo.recordKeywordSource(seg, view)
			if len(seg) >= minSegmentDecodeLen {
				memo.decode(seg, true)
			}
			if memo.inspectionIncomplete {
				return false
			}
			seen[seg] = struct{}{}
			return true
		})
		if memo.inspectionIncomplete {
			return
		}
	}
}

const (
	maxJSONFragmentCandidates = 256
	maxJSONFragmentWindow     = 1024
)

// reassembleAdjacentJSONStrings creates bounded rolling joins of adjacent JSON
// string values so a credential split across array elements or sibling fields
// is visible as one token window. Memory is O(window); output is capped.
func reassembleAdjacentJSONStrings(values []string) []string {
	if len(values) < 2 {
		return nil
	}
	windowSize := 256
	if len(values) > maxJSONFragmentCandidates {
		windowSize = 8
	}
	var out []string
	for end := 1; end < len(values) && len(out) < maxJSONFragmentCandidates; end++ {
		start := max(0, end-windowSize+1)
		var b strings.Builder
		for i := start; i <= end; i++ {
			v := values[i]
			if len(v) > maxJSONFragmentWindow {
				v = v[:maxJSONFragmentWindow]
			}
			if b.Len()+len(v) > maxJSONFragmentWindow {
				break
			}
			b.WriteString(v)
		}
		if b.Len() >= minSegmentDecodeLen {
			out = append(out, b.String())
		}
	}
	return out
}

// extractJSONStringValues extracts scalar strings from valid JSON payloads for
// bounded reassembly and segment scanning without mutating malformed inputs.
func extractJSONStringValues(raw string, maxStrings int) (values []string, truncated bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false
	}
	var root any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	const maxJSONWalkDepth = 128
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if truncated {
			return
		}
		if depth > maxJSONWalkDepth {
			truncated = true
			return
		}
		switch x := v.(type) {
		case string:
			if len(values) >= maxStrings {
				truncated = true
				return
			}
			values = append(values, x)
		case []any:
			for _, elem := range x {
				walk(elem, depth+1)
				if truncated {
					return
				}
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				walk(x[k], depth+1)
				if truncated {
					return
				}
			}
		}
	}
	walk(root, 0)
	return values, truncated
}
