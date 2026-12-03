// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package skillscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

const (
	skillFileName       = "SKILL.md"
	defaultLockFileName = "watchman-skill-lock.yaml"
	maxScanFileBytes    = 2 << 20 // 2 MiB
)

var (
	referencedPathPattern     = regexp.MustCompile("(?:^|[[:space:]\"'`])((?:\\.{1,2}/)?[A-Za-z0-9_./-]+\\.(?:sh|bash|zsh|py|js|ts|mjs|go|rb|pl|yaml|yml|json|toml))")
	referencedRelativePattern = regexp.MustCompile("(?:^|[[:space:]\"'`])(\\.{1,2}/[A-Za-z0-9_.][A-Za-z0-9_./-]*)")
)

const referenceTrailingPunctuation = ".,;:!?)]}'\""

type fileContent struct {
	path    string
	relPath string
	raw     string
	lines   []string
}

type skillInput struct {
	id            string
	path          string
	root          string
	content       []byte
	info          os.FileInfo
	files         []fileContent
	refFiles      []ReferencedFile
	scanFiles     []string
	oversize      []string
	uninspectable []uninspectableRef
}

// DefaultLockFile returns the default skill baseline lockfile name.
func DefaultLockFile() string {
	return defaultLockFileName
}

// DefaultPaths returns existing local agent skill and instruction directories.
func DefaultPaths() []string {
	home, homeErr := os.UserHomeDir()
	var candidates []string
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "claude", "skills"))
	}
	if homeErr == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".claude", "skills"),
			filepath.Join(home, ".claude", "agents"),
			filepath.Join(home, ".codex", "agents"),
		)
	}
	return existingPaths(candidates)
}

func existingPaths(paths []string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, p := range paths {
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			continue
		}
		if _, err := os.Lstat(clean); err == nil {
			out = append(out, clean)
			seen[clean] = struct{}{}
		}
	}
	return out
}

func discoverSkills(paths []string) ([]skillInput, error) {
	if len(paths) == 0 {
		paths = DefaultPaths()
	}
	var skillPaths []string
	seen := map[string]struct{}{}
	add := func(path string) {
		clean := filepath.Clean(path)
		if _, ok := seen[clean]; ok {
			return
		}
		seen[clean] = struct{}{}
		skillPaths = append(skillPaths, clean)
	}
	for _, root := range paths {
		clean := filepath.Clean(root)
		info, err := os.Lstat(clean)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", clean, err)
		}
		if !info.IsDir() {
			add(clean)
			continue
		}
		if _, err := os.Lstat(filepath.Join(clean, skillFileName)); err == nil {
			add(filepath.Join(clean, skillFileName))
			continue
		}
		if isCodexAgentsDir(clean) {
			if err := addMarkdownFiles(clean, add); err != nil {
				return nil, err
			}
			continue
		}
		if err := filepath.WalkDir(clean, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return fmt.Errorf("walk %s: %w", path, err)
			}
			if d.IsDir() {
				return nil
			}
			if d.Name() == skillFileName || (isCodexAgentsDir(filepath.Dir(path)) && strings.EqualFold(filepath.Ext(path), ".md")) {
				add(path)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	sort.Strings(skillPaths)

	inputs := make([]skillInput, 0, len(skillPaths))
	usedIDs := map[string]int{}
	for _, path := range skillPaths {
		input, err := loadSkill(path)
		if err != nil {
			return nil, err
		}
		baseID := input.id
		if n := usedIDs[baseID]; n > 0 {
			input.id = fmt.Sprintf("%s-%d", baseID, n+1)
		}
		usedIDs[baseID]++
		inputs = append(inputs, input)
	}
	return inputs, nil
}

func addMarkdownFiles(root string, add func(string)) error {
	entries, err := os.ReadDir(filepath.Clean(root))
	if err != nil {
		return fmt.Errorf("read dir %s: %w", root, err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			continue
		}
		add(filepath.Join(root, entry.Name()))
	}
	return nil
}

func isCodexAgentsDir(path string) bool {
	clean := filepath.ToSlash(filepath.Clean(path))
	return strings.HasSuffix(clean, "/.codex/agents") || clean == ".codex/agents"
}

func loadSkill(path string) (skillInput, error) {
	clean := filepath.Clean(path)
	info, err := os.Lstat(clean)
	if err != nil {
		return skillInput{}, fmt.Errorf("stat %s: %w", clean, err)
	}
	if !info.Mode().IsRegular() {
		return skillInput{}, fmt.Errorf("%s is not a regular file", clean)
	}
	root := filepath.Dir(clean)
	id := strings.TrimSuffix(filepath.Base(clean), filepath.Ext(clean))
	if filepath.Base(clean) == skillFileName {
		id = filepath.Base(root)
	}
	input := skillInput{id: id, path: clean, root: root, info: info}
	if info.Size() > maxScanFileBytes {
		input.oversize = append(input.oversize, clean)
		if err := input.loadReferencedFiles(); err != nil {
			return skillInput{}, err
		}
		return input, nil
	}
	data, grew, refusedSkill, err := readScanFile(clean, info)
	if err != nil {
		return skillInput{}, fmt.Errorf("read %s: %w", clean, err)
	}
	if refusedSkill != "" {
		return skillInput{}, fmt.Errorf("read %s: %s", clean, refusedSkill)
	}
	if grew {
		input.oversize = append(input.oversize, clean)
		if err := input.loadReferencedFiles(); err != nil {
			return skillInput{}, err
		}
		return input, nil
	}
	raw := string(data)
	input.content = data
	input.scanFiles = []string{clean}
	input.files = []fileContent{{
		path:    clean,
		relPath: filepath.Base(clean),
		raw:     raw,
		lines:   splitLines(raw),
	}}
	if err := input.loadReferencedFiles(); err != nil {
		return skillInput{}, err
	}
	return input, nil
}

func (s *skillInput) markUninspectable(path, reason string) {
	s.uninspectable = append(s.uninspectable, uninspectableRef{
		path:   filepath.Clean(path),
		reason: reason,
	})
}

func (s *skillInput) loadReferencedFiles() error {
	refs := referencedFilesFromSkill(s.root, string(s.content))
	for rel := range referencedDirs(s.root) {
		refs[rel] = struct{}{}
	}
	var rels []string
	for rel := range refs {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		path := filepath.Join(s.root, filepath.FromSlash(rel))
		info, err := os.Lstat(filepath.Clean(path))
		if err != nil {
			continue
		}
		if info.IsDir() {
			continue
		}
		refused := ""
		if !info.Mode().IsRegular() {
			refused = "not a regular file; a symlink is not followed because its target can leave the skill directory"
		}
		var (
			data []byte
			grew bool
		)
		if refused == "" {
			if info.Size() > maxScanFileBytes {
				s.oversize = append(s.oversize, filepath.Clean(path))
				continue
			}
			data, grew, refused, err = readScanFile(filepath.Clean(path), info)
			if err != nil {
				return fmt.Errorf("read referenced file %s: %w", path, err)
			}
		}
		if refused != "" {
			s.markUninspectable(path, refused)
			continue
		}
		if grew {
			s.oversize = append(s.oversize, filepath.Clean(path))
			continue
		}
		raw := string(data)
		s.refFiles = append(s.refFiles, ReferencedFile{
			Path:   rel,
			SHA256: sha256Hex(data),
			Mode:   modeString(info.Mode()),
		})
		s.scanFiles = append(s.scanFiles, filepath.Clean(path))
		s.files = append(s.files, fileContent{
			path:    filepath.Clean(path),
			relPath: rel,
			raw:     raw,
			lines:   splitLines(raw),
		})
	}
	return nil
}

func referencedFilesFromSkill(root, content string) map[string]struct{} {
	refs := map[string]struct{}{}
	for _, pattern := range []*regexp.Regexp{referencedPathPattern, referencedRelativePattern} {
		for _, match := range pattern.FindAllStringSubmatch(content, -1) {
			for _, candidate := range referenceCandidates(root, match[1]) {
				refs[candidate] = struct{}{}
			}
		}
	}
	return refs
}

func referenceCandidates(root, match string) []string {
	if rel, ok := resolvedInsideSkill(root, match); ok {
		return []string{rel}
	}
	if trimmed := strings.TrimRight(match, referenceTrailingPunctuation); trimmed != match {
		if rel, ok := resolvedInsideSkill(root, trimmed); ok {
			return []string{rel}
		}
	}
	if rel, ok := containedRelativePath(root, match); ok {
		return []string{rel}
	}
	return nil
}

func resolvedInsideSkill(root, candidate string) (string, bool) {
	rel, ok := containedRelativePath(root, candidate)
	if !ok {
		return "", false
	}
	if _, err := os.Lstat(filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))); err != nil {
		return "", false
	}
	return rel, true
}

func referencedDirs(root string) map[string]struct{} {
	refs := map[string]struct{}{}
	for _, dirName := range []string{"scripts", "bin", "hooks"} {
		dir := filepath.Join(root, dirName)
		info, err := os.Lstat(filepath.Clean(dir))
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, ok := containedRelativePath(root, path)
			if ok {
				refs[rel] = struct{}{}
			}
			return nil
		})
	}
	return refs
}

func containedRelativePath(root, candidate string) (string, bool) {
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return "", false
	}
	path := filepath.Clean(candidate)
	if !filepath.IsAbs(path) {
		path = filepath.Join(absRoot, path)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if !parentChainContained(absRoot, absPath) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

func parentChainContained(absRoot, absPath string) bool {
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return true
	}
	realParent, err := filepath.EvalSymlinks(filepath.Dir(absPath))
	if err != nil {
		return true
	}
	rel, err := filepath.Rel(realRoot, realParent)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func readScanFile(path string, want os.FileInfo) (data []byte, grew bool, refused string, err error) {
	f, err := securefile.OpenRegularNonblocking(filepath.Clean(path))
	if err != nil {
		return nil, false, "could not be opened for inspection, so its content is unknown", nil
	}
	defer func() { _ = f.Close() }()
	got, statErr := f.Stat()
	if statErr != nil {
		return nil, false, "", statErr
	}
	if !got.Mode().IsRegular() || !os.SameFile(want, got) {
		return nil, false, "changed identity between validation and read; the bytes opened were not the regular file that was checked", nil
	}
	body, readErr := io.ReadAll(io.LimitReader(f, maxScanFileBytes+1))
	if readErr != nil {
		return nil, false, "", readErr
	}
	if len(body) > maxScanFileBytes {
		return nil, true, "", nil
	}
	return body, false, "", nil
}

func splitLines(content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func modeString(mode os.FileMode) string {
	return fmt.Sprintf("0o%03o", mode.Perm())
}
