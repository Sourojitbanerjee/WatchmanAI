// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package normalize provides Unicode and encoding normalization pipelines for
// Watchman scanning surfaces (DLP, prompt injection, URL, tool text, and seed detection).
package normalize

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var (
	tagPrefixLow  = string([]byte{0xf3, 0xa0, 0x80})
	tagPrefixHigh = string([]byte{0xf3, 0xa0, 0x81})
)

// ContainsTags reports whether s contains UTF-8 sequences from the Unicode Tags block (U+E0000..U+E007F).
func ContainsTags(s string) bool {
	return strings.Contains(s, tagPrefixLow) || strings.Contains(s, tagPrefixHigh)
}

// DecodeTags decodes Unicode Tag scalars (U+E0020..U+E007E -> ASCII) while
// discarding framing tag scalars (U+E0001, U+E007F) and preserving other runes.
func DecodeTags(s string) string {
	if !ContainsTags(s) {
		return s
	}
	var b strings.Builder
	copied := 0
	for i, r := range s {
		printable := r >= 0xe0020 && r <= 0xe007e
		if !printable && r != 0xe0001 && r != 0xe007f {
			continue
		}
		if copied == 0 {
			b.Grow(len(s))
		}
		b.WriteString(s[copied:i])
		if printable {
			b.WriteRune(r - 0xe0000)
		}
		copied = i + utf8.RuneLen(r)
	}
	if copied == 0 {
		return s
	}
	b.WriteString(s[copied:])
	return b.String()
}

// MCPToolNameAlias returns the canonical short tool suffix of mcp__<server>__<tool>
// or bounded namespace<sep>tool presentation aliases.
func MCPToolNameAlias(name string) (string, bool) {
	if strings.HasPrefix(strings.ToLower(name), "mcp__") {
		parts := strings.SplitN(name, "__", 3)
		if len(parts) != 3 || !strings.EqualFold(parts[0], "mcp") || !mcpToolNameSegment(parts[1]) || strings.Contains(parts[2], "__") || !mcpToolNameSegment(parts[2]) {
			return "", false
		}
		return parts[2], true
	}

	for _, separator := range []byte{'.', ':'} {
		if strings.Count(name, string(separator)) == 0 {
			continue
		}
		if strings.Count(name, string(separator)) != 1 {
			return "", false
		}
		index := strings.IndexByte(name, separator)
		if !mcpToolNameSegment(name[:index]) || !mcpToolNameSegment(name[index+1:]) {
			return "", false
		}
		return name[index+1:], true
	}

	return name, mcpToolNameSegment(name)
}

func mcpToolNameSegment(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// InvisibleRanges defines Unicode ranges stripped across Watchman scanning views.
var InvisibleRanges = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x00AD, Hi: 0x00AD, Stride: 1}, // soft hyphen
		{Lo: 0x115F, Hi: 0x1160, Stride: 1}, // Hangul fillers
		{Lo: 0x200B, Hi: 0x200F, Stride: 1}, // zero-width / directional marks
		{Lo: 0x202A, Hi: 0x202E, Stride: 1}, // bidi embedding & override
		{Lo: 0x2060, Hi: 0x2064, Stride: 1}, // word joiner / invisible operators
		{Lo: 0x2066, Hi: 0x2069, Stride: 1}, // bidi isolates
		{Lo: 0x3164, Hi: 0x3164, Stride: 1}, // Hangul filler
		{Lo: 0xFE00, Hi: 0xFE0F, Stride: 1}, // variation selectors 1-16
		{Lo: 0xFEFF, Hi: 0xFEFF, Stride: 1}, // BOM / ZWNBSP
		{Lo: 0xFFF9, Hi: 0xFFFB, Stride: 1}, // interlinear annotation anchors
	},
	R32: []unicode.Range32{
		{Lo: 0xE0000, Hi: 0xE007F, Stride: 1}, // Unicode Tags block
		{Lo: 0xE0100, Hi: 0xE01EF, Stride: 1}, // variation selectors supplement
	},
}

var confusableMap = map[rune]rune{
	// Cyrillic uppercase -> Latin
	'\u0410': 'A', '\u0412': 'B', '\u0421': 'C', '\u0415': 'E',
	'\u041D': 'H', '\u0406': 'I', '\u0408': 'J', '\u041A': 'K',
	'\u041C': 'M', '\u041E': 'O', '\u0420': 'P', '\u0405': 'S',
	'\u0422': 'T', '\u0425': 'X',
	// Cyrillic lowercase -> Latin
	'\u0430': 'a', '\u0432': 'v', '\u0435': 'e', '\u043D': 'h',
	'\u0456': 'i', '\u043A': 'k', '\u043C': 'm', '\u043E': 'o',
	'\u0440': 'p', '\u0441': 'c', '\u0442': 't', '\u0443': 'y',
	'\u0445': 'x', '\u0458': 'j', '\u0455': 's',
	// Greek uppercase -> Latin
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z',
	'\u0397': 'H', '\u0399': 'I', '\u039A': 'K', '\u039C': 'M',
	'\u039D': 'N', '\u039F': 'O', '\u03A1': 'P', '\u03A4': 'T',
	'\u03A5': 'Y', '\u03A7': 'X',
	// Greek lowercase -> Latin
	'\u03B1': 'a', '\u03B5': 'e', '\u03B9': 'i', '\u03BA': 'k',
	'\u03BD': 'v', '\u03BF': 'o',
	// Armenian -> Latin
	'\u0555': 'O', '\u0585': 'o', '\u054D': 'S', '\u057D': 's',
	'\u054C': 'L', '\u0570': 'h', '\u0578': 'n', '\u057C': 'n',
	'\u0561': 'a',
	// Cherokee -> Latin
	'\u13AA': 'A', '\u13A2': 'I', '\u13D2': 'P', '\u13DA': 'S',
	'\u13A1': 'E', '\u13B3': 'W', '\u13D4': 'T',
	// Latin stroke/bar letters
	'\u00D8': 'O', '\u00F8': 'o', '\u0110': 'D', '\u0111': 'd',
	'\u0141': 'L', '\u0142': 'l', '\u0126': 'H', '\u0127': 'h',
	'\u0166': 'T', '\u0167': 't',
	// Latin Extended / small caps
	'\u1D00': 'A', '\u0299': 'B', '\u1D04': 'C', '\u1D05': 'D',
	'\u1D07': 'E', '\uA730': 'F', '\u0262': 'G', '\u029C': 'H',
	'\u026A': 'I', '\u1D0A': 'J', '\u1D0B': 'K', '\u029F': 'L',
	'\u1D0D': 'M', '\u0274': 'N', '\u1D0F': 'O', '\u1D18': 'P',
	'\u0280': 'R', '\uA731': 'S', '\u1D1B': 'T', '\u1D1C': 'U',
	'\u1D20': 'V', '\u1D21': 'W', '\u028F': 'Y', '\u1D22': 'Z',
	// Negative Squared Latin Capital Letters (U+1F170..U+1F189)
	'\U0001F170': 'A', '\U0001F171': 'B', '\U0001F172': 'C', '\U0001F173': 'D',
	'\U0001F174': 'E', '\U0001F175': 'F', '\U0001F176': 'G', '\U0001F177': 'H',
	'\U0001F178': 'I', '\U0001F179': 'J', '\U0001F17A': 'K', '\U0001F17B': 'L',
	'\U0001F17C': 'M', '\U0001F17D': 'N', '\U0001F17E': 'O', '\U0001F17F': 'P',
	'\U0001F180': 'Q', '\U0001F181': 'R', '\U0001F182': 'S', '\U0001F183': 'T',
	'\U0001F184': 'U', '\U0001F185': 'V', '\U0001F186': 'W', '\U0001F187': 'X',
	'\U0001F188': 'Y', '\U0001F189': 'Z',
	// Regional Indicator Symbols (U+1F1E6..U+1F1FF)
	'\U0001F1E6': 'A', '\U0001F1E7': 'B', '\U0001F1E8': 'C', '\U0001F1E9': 'D',
	'\U0001F1EA': 'E', '\U0001F1EB': 'F', '\U0001F1EC': 'G', '\U0001F1ED': 'H',
	'\U0001F1EE': 'I', '\U0001F1EF': 'J', '\U0001F1F0': 'K', '\U0001F1F1': 'L',
	'\U0001F1F2': 'M', '\U0001F1F3': 'N', '\U0001F1F4': 'O', '\U0001F1F5': 'P',
	'\U0001F1F6': 'Q', '\U0001F1F7': 'R', '\U0001F1F8': 'S', '\U0001F1F9': 'T',
	'\U0001F1FA': 'U', '\U0001F1FB': 'V', '\U0001F1FC': 'W', '\U0001F1FD': 'X',
	'\U0001F1FE': 'Y', '\U0001F1FF': 'Z',
}

// Whitespace maps non-ASCII Unicode whitespace separators to ASCII space.
func Whitespace(s string) string {
	return strings.Map(func(r rune) rune {
		if isExoticWhitespace(r) {
			return ' '
		}
		return r
	}, s)
}

// StripExoticWhitespace deletes non-ASCII Unicode whitespace characters while
// keeping standard ASCII whitespace intact.
func StripExoticWhitespace(s string) string {
	return strings.Map(func(r rune) rune {
		if isExoticWhitespace(r) {
			return -1
		}
		return r
	}, s)
}

func isExoticWhitespace(r rune) bool {
	switch r {
	case '\u00A0', '\u1680', '\u180E',
		'\u2000', '\u2001', '\u2002', '\u2003', '\u2004',
		'\u2005', '\u2006', '\u2007', '\u2008', '\u2009', '\u200A',
		'\u2028', '\u2029', '\u202F', '\u205F', '\u3000':
		return true
	default:
		return false
	}
}

// ZalgoSuspiciousThreshold is the minimum consecutive combining-mark count on a
// base rune before flagging steganographic/Zalgo combining-mark abuse.
const ZalgoSuspiciousThreshold = 3

// ZalgoDensity returns the maximum consecutive Unicode combining marks (Mn) in s.
func ZalgoDensity(s string) int {
	maxRun := 0
	cur := 0
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
			continue
		}
		cur = 0
	}
	return maxRun
}

// ZalgoSuspicious reports whether combining mark stacking meets or exceeds ZalgoSuspiciousThreshold.
func ZalgoSuspicious(s string) bool {
	return ZalgoDensity(s) >= ZalgoSuspiciousThreshold
}

// Leetspeak folds common digit/symbol substitutions used in obfuscated payloads.
func Leetspeak(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '0':
			return 'o'
		case '1':
			return 'i'
		case '3':
			return 'e'
		case '4':
			return 'a'
		case '5':
			return 's'
		case '7':
			return 't'
		case '@':
			return 'a'
		case '$':
			return 's'
		}
		return r
	}, s)
}

func mapInvisible(s string, replacement rune) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x1F && r != '\t' && r != '\n' && r != '\r' {
			return replacement
		}
		if r == 0x7F || (r >= 0x80 && r <= 0x9F) || unicode.Is(InvisibleRanges, r) {
			return replacement
		}
		return r
	}, s)
}

// StripZeroWidth removes non-whitespace control characters and invisible runes.
func StripZeroWidth(s string) string {
	return mapInvisible(s, -1)
}

// ReplaceInvisibleWithSpace replaces invisible/control characters with spaces so
// word boundaries remain intact during policy matching.
func ReplaceInvisibleWithSpace(s string) string {
	return mapInvisible(s, ' ')
}

// ConfusableToASCII maps cross-script lookalike characters to Latin ASCII equivalents.
func ConfusableToASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x80 {
			return r
		}
		if mapped, ok := confusableMap[r]; ok {
			return mapped
		}
		return r
	}, s)
}

// StripCombiningMarks decomposes s via NFD and removes all Mn combining marks.
func StripCombiningMarks(s string) string {
	s = norm.NFD.String(s)
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, s)
}

// StripControlChars removes C0, C1, DEL, and Unicode invisible runes (including \t, \n, \r).
func StripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if isDLPControl(r) {
			return -1
		}
		return r
	}, s)
}

func isDLPControl(r rune) bool {
	return r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) || unicode.Is(InvisibleRanges, r)
}

// ForDLP applies the canonical DLP normalization pipeline: strip control/invisible
// and exotic whitespace runes, NFKC fold, strip newly folded controls, map
// confusables to ASCII, and strip combining marks.
func ForDLP(s string) string {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return normalizeSegmented(s, &segmentTablesOnce().dlp, forDLPFull)
		}
		if s[i] < ' ' || s[i] == 0x7f {
			return forDLPASCIIControls(s, i)
		}
	}
	return s
}

func forDLPASCIIControls(s string, first int) string {
	for i := first + 1; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return normalizeSegmented(s, &segmentTablesOnce().dlp, forDLPFull)
		}
	}
	var out strings.Builder
	out.Grow(len(s) - 1)
	out.WriteString(s[:first])
	for i := first + 1; i < len(s); i++ {
		if s[i] >= ' ' && s[i] != 0x7f {
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

func forDLPFull(s string) string {
	s = strings.Map(func(r rune) rune {
		if isDLPControl(r) || isExoticWhitespace(r) {
			return -1
		}
		return r
	}, s)
	folded := norm.NFKC.String(s)
	if folded != s {
		folded = StripControlChars(folded)
	}
	s = ConfusableToASCII(folded)
	return StripCombiningMarks(s)
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// ForMatching normalizes untrusted text for prompt-injection and content matching.
func ForMatching(s string) string {
	return matchingNormalize(s, true)
}

func matchingNormalize(s string, recompose bool) string {
	if isPrintableASCII(s) {
		return s
	}
	if recompose {
		return normalizeSegmented(s, &segmentTablesOnce().matching[1], recomposedMatchingFull)
	}
	return normalizeSegmented(s, &segmentTablesOnce().matching[0], decomposedMatchingFull)
}

func recomposedMatchingFull(s string) string  { return matchingNormalizeFull(s, true) }
func decomposedMatchingFull(s string) string  { return matchingNormalizeFull(s, false) }
func matchingNormalizeFull(s string, recompose bool) string {
	s = StripZeroWidth(s)
	folded := norm.NFKC.String(s)
	if folded != s {
		folded = StripZeroWidth(folded)
	}
	s = ConfusableToASCII(folded)
	s = StripCombiningMarks(s)
	if recompose {
		s = norm.NFC.String(s)
	}
	return Whitespace(s)
}

// ForMatchingSpaced behaves like ForMatching while turning invisible/control runes
// into spaces so word boundaries split by zero-width characters remain intact.
func ForMatchingSpaced(s string) string {
	if isPrintableASCII(s) {
		return s
	}
	return ForMatching(ReplaceInvisibleWithSpace(norm.NFKC.String(ReplaceInvisibleWithSpace(s))))
}

// ContainsInvisible reports whether s contains characters removed by ForMatching.
func ContainsInvisible(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return isMatchingStripped(r) || foldsToInvisible(r)
	})
}

func foldsToInvisible(r rune) bool {
	if r < utf8.RuneSelf {
		return false
	}
	var buf [utf8.UTFMax]byte
	decomp := norm.NFKC.Properties(buf[:utf8.EncodeRune(buf[:], r)]).Decomposition()
	return bytes.ContainsFunc(decomp, func(d rune) bool { return unicode.Is(InvisibleRanges, d) })
}

// ASCIIUpper uppercases ASCII letters without full Unicode case mapping.
func ASCIIUpper(s string) string {
	if !utf8.ValidString(s) {
		return asciiUpperRepairing(s)
	}
	first := -1
	for i := 0; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			first = i
			break
		}
	}
	if first < 0 {
		return s
	}
	b := []byte(s)
	for i := first; i < len(b); i++ {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

func asciiUpperRepairing(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			b = append(b, c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b = utf8.AppendRune(b, utf8.RuneError)
		} else {
			b = append(b, s[i:i+size]...)
		}
		i += size
	}
	return string(b)
}

// DecodeJSONUnicodeEscapes decodes \uXXXX and UTF-16 surrogate pairs in s without failing
// on truncated/malformed escapes.
func DecodeJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if r, size, ok := jsonUnicodeScalar(s[i:]); ok {
			b.WriteRune(r)
			i += size
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func jsonUnicodeScalar(s string) (rune, int, bool) {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return 0, 0, false
	}
	value, ok := parseHex4(s[2:6])
	if !ok {
		return 0, 0, false
	}
	if value >= 0xDC00 && value <= 0xDFFF {
		return unicode.ReplacementChar, 6, true
	}
	if value < 0xD800 || value > 0xDBFF {
		return value, 6, true
	}
	if len(s) < 12 || s[6] != '\\' || s[7] != 'u' {
		return unicode.ReplacementChar, 6, true
	}
	low, ok := parseHex4(s[8:12])
	if !ok || low < 0xDC00 || low > 0xDFFF {
		return unicode.ReplacementChar, 6, true
	}
	return 0x10000 + ((value-0xD800)<<10 | (low - 0xDC00)), 12, true
}

func parseHex4(s string) (rune, bool) {
	if len(s) != 4 {
		return 0, false
	}
	var value rune
	for i := 0; i < 4; i++ {
		c := rune(s[i])
		var digit rune
		switch {
		case c >= '0' && c <= '9':
			digit = c - '0'
		case c >= 'a' && c <= 'f':
			digit = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			digit = c - 'A' + 10
		default:
			return 0, false
		}
		value = value<<4 | digit
	}
	return value, true
}

// ForPolicy applies NFKC, confusable mapping, mark removal, and whitespace
// normalization while converting invisible/control runes into spaces.
func ForPolicy(s string) string {
	s = ReplaceInvisibleWithSpace(s)
	s = ReplaceInvisibleWithSpace(norm.NFKC.String(s))
	s = ConfusableToASCII(s)
	s = StripCombiningMarks(s)
	return Whitespace(s)
}

// FoldVowels collapses ASCII vowels to 'a'/'A' as an evasion-resistant matching pass.
func FoldVowels(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case 'a', 'e', 'i', 'o', 'u':
			return 'a'
		case 'A', 'E', 'I', 'O', 'U':
			return 'A'
		}
		return r
	}, s)
}

// ForToolText normalizes MCP/skill description text with control stripping + leetspeak folding.
func ForToolText(s string) string {
	return toolTextNormalize(s, StripControlChars)
}

// ForToolTextSpaced normalizes MCP/skill description text while converting control runes to spaces.
func ForToolTextSpaced(s string) string {
	return toolTextNormalize(s, replaceToolControlsWithSpace)
}

func replaceToolControlsWithSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if isDLPControl(r) {
			return ' '
		}
		return r
	}, s)
}

func toolTextNormalize(s string, controls func(string) string) string {
	s = controls(s)
	s = controls(norm.NFKC.String(s))
	s = ConfusableToASCII(s)
	s = StripCombiningMarks(s)
	s = Leetspeak(s)
	return Whitespace(s)
}
