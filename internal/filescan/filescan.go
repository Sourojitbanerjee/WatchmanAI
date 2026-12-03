// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package filescan detects invisible Unicode, bidirectional control characters,
// Unicode Tag smuggling, and anomalous control characters in files at rest,
// such as agent-context files (CLAUDE.md, AGENTS.md, GEMINI.md, SKILL.md,
// .cursorrules, .clinerules, .windsurfrules, SOUL.md).
package filescan

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// Category classifies an invisible-character finding by attack relevance.
type Category string

const (
	// CategoryBidi covers directional embedding/override/isolate controls used
	// to reorder displayed text relative to underlying bytes.
	CategoryBidi Category = "bidi-control"
	// CategoryTag covers the Unicode Tags block (U+E0000..U+E007F), which can
	// smuggle invisible ASCII payloads.
	CategoryTag Category = "tag-char"
	// CategoryZeroWidth covers zero-width splitters and invisible formatting runes.
	CategoryZeroWidth Category = "zero-width"
	// CategoryControl covers C0/C1/DEL control characters excluding \t, \n, \r.
	CategoryControl Category = "control-char"
)

// Severity ranks how alarming a finding is for repository/skill gating.
type Severity string

const (
	SeverityHigh Severity = "high"
	SeverityMed  Severity = "medium"
	SeverityLow  Severity = "low"
)

// Finding is one invisible/control character located in a scanned file.
type Finding struct {
	Path      string   `json:"path"`
	Line      int      `json:"line"`
	Col       int      `json:"col"` // 1-based rune column within the line
	CodePoint string   `json:"code_point"`
	Name      string   `json:"name"`
	Category  Category `json:"category"`
	Severity  Severity `json:"severity"`
}

// Skip records an uninspected file and why it was not scanned.
type Skip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Result aggregates a file scan over one or more paths.
type Result struct {
	Findings     []Finding `json:"findings"`
	Skipped      []Skip    `json:"skipped"`
	Refused      []Skip    `json:"refused,omitempty"`
	FilesScanned int       `json:"files_scanned"`
}

// Options tune a path scan.
type Options struct {
	MaxFileBytes      int64
	ExtraExcludeDirs  []string
	IncludeDepDirs    bool
	ExtraContextFiles []string
}

const defaultMaxFileBytes = 5 << 20 // 5 MiB

var defaultExcludeDirs = map[string]struct{}{
	".git": {}, "node_modules": {}, "vendor": {}, "dist": {},
	".venv": {}, "__pycache__": {}, ".cache": {},
}

type suspectRune struct {
	name string
	cat  Category
	sev  Severity
}

var suspects = buildSuspects()

func buildSuspects() map[rune]suspectRune {
	m := map[rune]suspectRune{}
	put := func(lo, hi rune, name string, cat Category, sev Severity) {
		for r := lo; r <= hi; r++ {
			m[r] = suspectRune{name: name, cat: cat, sev: sev}
		}
	}
	put(0x200B, 0x200B, "ZERO WIDTH SPACE", CategoryZeroWidth, SeverityHigh)
	put(0x200C, 0x200C, "ZERO WIDTH NON-JOINER", CategoryZeroWidth, SeverityLow)
	put(0x200D, 0x200D, "ZERO WIDTH JOINER", CategoryZeroWidth, SeverityLow)
	put(0x200E, 0x200F, "DIRECTIONAL MARK", CategoryBidi, SeverityMed)
	put(0x202A, 0x202E, "BIDI EMBEDDING/OVERRIDE", CategoryBidi, SeverityHigh)
	put(0x2066, 0x2069, "BIDI ISOLATE", CategoryBidi, SeverityHigh)
	put(0x2060, 0x2060, "WORD JOINER", CategoryZeroWidth, SeverityHigh)
	put(0x2061, 0x2064, "INVISIBLE OPERATOR", CategoryZeroWidth, SeverityMed)
	put(0xFEFF, 0xFEFF, "ZERO WIDTH NO-BREAK SPACE (BOM)", CategoryZeroWidth, SeverityMed)
	put(0x00AD, 0x00AD, "SOFT HYPHEN", CategoryZeroWidth, SeverityLow)
	put(0x061C, 0x061C, "ARABIC LETTER MARK", CategoryBidi, SeverityMed)
	put(0x034F, 0x034F, "COMBINING GRAPHEME JOINER", CategoryZeroWidth, SeverityLow)
	put(0x180E, 0x180E, "MONGOLIAN VOWEL SEPARATOR", CategoryZeroWidth, SeverityMed)
	put(0x2800, 0x2800, "BRAILLE PATTERN BLANK", CategoryZeroWidth, SeverityLow)
	put(0x115F, 0x1160, "HANGUL FILLER", CategoryZeroWidth, SeverityMed)
	put(0x3164, 0x3164, "HANGUL FILLER", CategoryZeroWidth, SeverityMed)
	put(0xFFA0, 0xFFA0, "HALFWIDTH HANGUL FILLER", CategoryZeroWidth, SeverityMed)
	put(0xFFF9, 0xFFFB, "INTERLINEAR ANNOTATION", CategoryZeroWidth, SeverityMed)
	put(0xFE00, 0xFE0F, "VARIATION SELECTOR", CategoryZeroWidth, SeverityLow)
	put(0xE0100, 0xE01EF, "VARIATION SELECTOR SUPPLEMENT", CategoryZeroWidth, SeverityLow)
	put(0xE0000, 0xE007F, "TAG CHARACTER", CategoryTag, SeverityHigh)
	return m
}

func classifyRune(r rune) (suspectRune, bool) {
	if s, ok := suspects[r]; ok {
		return s, true
	}
	if isControl(r) {
		return suspectRune{name: "CONTROL CHARACTER", cat: CategoryControl, sev: SeverityMed}, true
	}
	return suspectRune{}, false
}

func isControl(r rune) bool {
	if r == '\t' || r == '\n' || r == '\r' {
		return false
	}
	return r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F)
}

// ScanText locates suspect invisible/control runes in content, returning
// 1-based line and rune column coordinates. A leading UTF-8 BOM at line 1,
// column 1 is downgraded to SeverityLow as a standard encoding artifact.
func ScanText(path, content string) []Finding {
	var out []Finding
	line, col := 1, 0
	first := true
	for _, r := range content {
		if r == '\n' {
			line++
			col = 0
			first = false
			continue
		}
		col++
		s, flagged := classifyRune(r)
		isFirstRune := first && col == 1
		first = false
		if !flagged {
			continue
		}
		sev := s.sev
		if r == 0xFEFF && isFirstRune {
			sev = SeverityLow
		}
		out = append(out, Finding{
			Path:      path,
			Line:      line,
			Col:       col,
			CodePoint: fmt.Sprintf("U+%04X", r),
			Name:      s.name,
			Category:  s.cat,
			Severity:  sev,
		})
	}
	return out
}

// readRegularFile opens path safely up to maxBytes, refusing symlinks,
// non-regular files, FIFOs/devices (via O_NONBLOCK/O_NOFOLLOW + inode re-check),
// oversized files, binary payloads, and undecodable UTF-16 streams.
func readRegularFile(path string, maxBytes int64) (content string, skipReason string, err error) {
	clean := filepath.Clean(path)
	info, err := os.Lstat(clean)
	if err != nil {
		return "", "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", "symlink (not followed)", nil
	}
	if !info.Mode().IsRegular() {
		return "", "not a regular file", nil
	}
	if info.Size() > maxBytes {
		return "", fmt.Sprintf("exceeds %d-byte limit (size %d)", maxBytes, info.Size()), nil
	}
	f, err := securefile.OpenRegularNonblocking(clean)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = f.Close() }()

	got, statErr := f.Stat()
	if statErr != nil {
		return "", "", statErr
	}
	if !got.Mode().IsRegular() || !os.SameFile(info, got) {
		return "", "file changed identity between check and open", nil
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", "", err
	}
	if int64(len(data)) > maxBytes {
		return "", fmt.Sprintf("exceeds %d-byte limit (grew during read)", maxBytes), nil
	}
	switch classifyContent(data) {
	case classUTF16:
		return "", "UTF-16 text (this scanner reads UTF-8)", nil
	case classBinary:
		return "", "binary content", nil
	case classText:
	}
	return string(data), "", nil
}

const (
	maxSparseNULs       = 2
	maxNULFraction      = 0.05
	minPrintablePct     = 0.95
	utf16SampleBytes    = 4096
	minUTF16NULs        = 2
	minUTF16NULFraction = 0.4
)

type contentClass int

const (
	classText contentClass = iota
	classUTF16
	classBinary
)

func classifyContent(b []byte) contentClass {
	if len(b) == 0 {
		return classText
	}
	if looksUTF16(b) {
		return classUTF16
	}
	nulCount := 0
	for _, c := range b {
		if c == 0 {
			nulCount++
		}
	}
	if nulCount > maxSparseNULs && float64(nulCount)/float64(len(b)) > maxNULFraction {
		return classBinary
	}
	if !utf8.Valid(b) {
		return classBinary
	}
	if printableFraction(b) < minPrintablePct {
		return classBinary
	}
	return classText
}

func looksUTF16(b []byte) bool {
	if len(b) >= 2 {
		if (b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF) {
			return true
		}
	}
	sample := b
	if len(sample) > utf16SampleBytes {
		sample = sample[:utf16SampleBytes]
	}
	if len(sample) < 4 || len(sample)%2 != 0 {
		return false
	}
	var even, odd int
	for i, c := range sample {
		if c != 0 {
			continue
		}
		if i%2 == 0 {
			even++
		} else {
			odd++
		}
	}
	total := even + odd
	if total < minUTF16NULs {
		return false
	}
	if even != 0 && odd != 0 {
		return false
	}
	return float64(total) >= float64(len(sample))*minUTF16NULFraction
}

func printableFraction(b []byte) float64 {
	var total, ok int
	for _, r := range string(b) {
		total++
		switch {
		case r == 0:
			ok++
		case r == '\n' || r == '\r' || r == '\t':
			ok++
		case unicode.IsPrint(r):
			ok++
		default:
			if _, suspect := suspects[r]; suspect {
				ok++
			}
		}
	}
	if total == 0 {
		return 1
	}
	return float64(ok) / float64(total)
}

var defaultContextFiles = map[string]struct{}{
	"CLAUDE.md":      {},
	"AGENTS.md":      {},
	"GEMINI.md":      {},
	"SKILL.md":       {},
	"SOUL.md":        {},
	".cursorrules":   {},
	".clinerules":    {},
	".windsurfrules": {},
}

func isContextFile(path string, extra []string) bool {
	base := filepath.Base(path)
	for name := range defaultContextFiles {
		if strings.EqualFold(base, name) {
			return true
		}
	}
	for _, name := range extra {
		if strings.EqualFold(base, name) {
			return true
		}
	}
	return false
}

// ScanFile scans one file. When scanned is false and err is nil, reason
// explains why the file was not inspected.
func ScanFile(path string, maxBytes int64) (findings []Finding, scanned bool, reason string, err error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileBytes
	}
	content, skipReason, err := readRegularFile(path, maxBytes)
	if err != nil {
		return nil, false, "", err
	}
	if skipReason != "" {
		return nil, false, skipReason, nil
	}
	return ScanText(path, content), true, "", nil
}

// ScanPaths walks each path (file or directory) and inspects all readable UTF-8
// files, segregating unreadable declared agent-context files into Result.Refused.
func ScanPaths(paths []string, opts Options) (Result, error) {
	excl := map[string]struct{}{}
	if !opts.IncludeDepDirs {
		for d := range defaultExcludeDirs {
			excl[d] = struct{}{}
		}
	}
	for _, d := range opts.ExtraExcludeDirs {
		excl[d] = struct{}{}
	}

	var res Result
	record := func(p, reason string) {
		entry := Skip{Path: p, Reason: reason}
		if isContextFile(p, opts.ExtraContextFiles) {
			res.Refused = append(res.Refused, entry)
			return
		}
		res.Skipped = append(res.Skipped, entry)
	}

	scanOne := func(p string) {
		findings, scanned, reason, err := ScanFile(p, opts.MaxFileBytes)
		if err != nil {
			record(p, "read error: "+err.Error())
			return
		}
		if !scanned {
			record(p, reason)
			return
		}
		res.FilesScanned++
		res.Findings = append(res.Findings, findings...)
	}

	for _, root := range paths {
		info, err := os.Lstat(root)
		if err != nil {
			return res, fmt.Errorf("stat %s: %w", root, err)
		}
		if !info.IsDir() {
			scanOne(root)
			continue
		}
		walkErr := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				if st, statErr := os.Lstat(p); statErr == nil && st.IsDir() {
					res.Skipped = append(res.Skipped, Skip{
						Path:   p,
						Reason: "directory not traversable: " + err.Error(),
					})
					return nil
				}
				record(p, "walk error: "+err.Error())
				return nil
			}
			if d.IsDir() {
				if _, skip := excl[d.Name()]; skip {
					return filepath.SkipDir
				}
				return nil
			}
			scanOne(p)
			return nil
		})
		if walkErr != nil {
			return res, fmt.Errorf("walk %s: %w", root, walkErr)
		}
	}
	return res, nil
}

// HighFindings returns only SeverityHigh findings.
func (r Result) HighFindings() []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Severity == SeverityHigh {
			out = append(out, f)
		}
	}
	return out
}

// Summary formats a human-readable line-by-line findings report.
func (r Result) Summary() string {
	if len(r.Findings) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range r.Findings {
		_, _ = fmt.Fprintf(&b, "%s:%d:%d  [%s] %s %s (%s)\n",
			f.Path, f.Line, f.Col, f.Severity, f.CodePoint, f.Name, f.Category)
	}
	return b.String()
}

// WriteReport writes findings, refusals, skips, and a summary tally to w.
func (r Result) WriteReport(w *bufio.Writer) {
	if s := r.Summary(); s != "" {
		_, _ = w.WriteString(s)
	}
	for _, rf := range r.Refused {
		_, _ = fmt.Fprintf(w, "REFUSED %s: %s (agent-context file, content unknown)\n", rf.Path, rf.Reason)
	}
	for _, sk := range r.Skipped {
		_, _ = fmt.Fprintf(w, "skipped %s: %s\n", sk.Path, sk.Reason)
	}
	if len(r.Refused) > 0 {
		_, _ = fmt.Fprintf(w, "scanned %d file(s), %d skipped, %d refused, %d finding(s)\n",
			r.FilesScanned, len(r.Skipped), len(r.Refused), len(r.Findings))
	} else {
		_, _ = fmt.Fprintf(w, "scanned %d file(s), %d skipped, %d finding(s)\n",
			r.FilesScanned, len(r.Skipped), len(r.Findings))
	}
	_ = w.Flush()
}

// ErrFindings signals that findings or context-file refusals were detected.
var ErrFindings = errors.New("invisible-character findings detected")
