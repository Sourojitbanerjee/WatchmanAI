// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package skillscan

import (
	"fmt"
	"path/filepath"
	"strings"
)

type regionKind string

const (
	regionScript regionKind = "script"
	regionFence  regionKind = "code_fence"

	maxFenceIndent = 3
	minFenceLen    = 3
)

type lineSpan struct {
	n    int
	text string
}

type codeRegion struct {
	relPath string
	kind    regionKind
	id      string
	lines   []lineSpan
}

func codeRegionsFor(f fileContent) []codeRegion {
	if !isMarkdownFile(f.relPath) {
		return []codeRegion{scriptRegion(f)}
	}
	return fencedRegions(f)
}

func isMarkdownFile(relPath string) bool {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".md", ".markdown", ".mdown", ".mkd":
		return true
	default:
		return false
	}
}

func scriptRegion(f fileContent) codeRegion {
	region := codeRegion{relPath: f.relPath, kind: regionScript, id: f.relPath + "#1"}
	for i, line := range f.lines {
		region.lines = append(region.lines, lineSpan{n: i + 1, text: line})
	}
	return region
}

func fencedRegions(f fileContent) []codeRegion {
	var (
		regions   []codeRegion
		cur       *codeRegion
		fenceChar byte
		fenceLen  int
	)
	for i, line := range f.lines {
		n := i + 1
		if cur == nil {
			if ch, ln, ok := fenceOpen(line); ok {
				fenceChar, fenceLen = ch, ln
				cur = &codeRegion{
					relPath: f.relPath,
					kind:    regionFence,
					id:      fmt.Sprintf("%s#%d", f.relPath, n),
				}
			}
			continue
		}
		if fenceClose(line, fenceChar, fenceLen) {
			if len(cur.lines) > 0 {
				regions = append(regions, *cur)
			}
			cur = nil
			continue
		}
		cur.lines = append(cur.lines, lineSpan{n: n, text: line})
	}
	if cur != nil && len(cur.lines) > 0 {
		regions = append(regions, *cur)
	}
	return regions
}

func fenceOpen(line string) (byte, int, bool) {
	body, ok := trimFenceIndent(line)
	if !ok {
		return 0, 0, false
	}
	ch, run, rest := leadingFenceRun(body)
	if run < minFenceLen {
		return 0, 0, false
	}
	if ch == '`' && strings.ContainsRune(rest, '`') {
		return 0, 0, false
	}
	return ch, run, true
}

func fenceClose(line string, openCh byte, openLen int) bool {
	body, ok := trimFenceIndent(line)
	if !ok {
		return false
	}
	ch, run, rest := leadingFenceRun(body)
	if ch != openCh || run < openLen {
		return false
	}
	return strings.TrimSpace(rest) == ""
}

func trimFenceIndent(line string) (string, bool) {
	indent := 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
	}
	if indent > maxFenceIndent {
		return "", false
	}
	return line[indent:], true
}

func leadingFenceRun(body string) (byte, int, string) {
	if body == "" || (body[0] != '`' && body[0] != '~') {
		return 0, 0, body
	}
	ch := body[0]
	run := 0
	for run < len(body) && body[run] == ch {
		run++
	}
	return ch, run, body[run:]
}
