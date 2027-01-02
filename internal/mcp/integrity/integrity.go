// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package integrity generates, verifies, and Ed25519-signs canonical SHA-256
// manifests pinning MCP server executables and script directories before launch.
package integrity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// ManifestSchemaVersion identifies the Watchman MCP integrity manifest format.
	ManifestSchemaVersion = 1
	maxManifestFiles      = 20000
	maxHashedFileBytes    = 256 * 1024 * 1024 // 256 MiB per executable/asset
)

// FileEntry pins one relative file path to its size and SHA-256 digest.
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest records canonical integrity pins for an MCP server target.
type Manifest struct {
	SchemaVersion int         `json:"schema_version"`
	GeneratedAt   string      `json:"generated_at"`
	Root          string      `json:"root"`
	Files         []FileEntry `json:"files"`
	Digest        string      `json:"digest"`
}

// VerificationResult reports exact differences between disk state and a manifest.
type VerificationResult struct {
	OK       bool     `json:"ok"`
	Digest   string   `json:"digest"`
	Checked  int      `json:"checked"`
	Modified []string `json:"modified,omitempty"`
	Missing  []string `json:"missing,omitempty"`
	Added    []string `json:"added,omitempty"`
	Refused  []string `json:"refused,omitempty"`
}

// Generate computes a deterministic SHA-256 manifest for a file or directory.
// Symlinks and special files fail closed.
func Generate(target string) (Manifest, error) {
	clean := filepath.Clean(target)
	info, err := os.Lstat(clean)
	if err != nil {
		return Manifest{}, fmt.Errorf("integrity: stat %q: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Manifest{}, fmt.Errorf("integrity: refusing symlink root %q", clean)
	}

	var entries []FileEntry
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return Manifest{}, fmt.Errorf("integrity: %q is not a regular file", clean)
		}
		fe, herr := hashRegularFile(clean, filepath.Base(clean))
		if herr != nil {
			return Manifest{}, herr
		}
		entries = append(entries, fe)
	} else {
		walkErr := filepath.WalkDir(clean, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if p == clean {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("integrity: refusing symlink %q", p)
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("integrity: refusing non-regular file %q", p)
			}
			if len(entries) >= maxManifestFiles {
				return fmt.Errorf("integrity: file count exceeds limit %d", maxManifestFiles)
			}
			rel, rerr := filepath.Rel(clean, p)
			if rerr != nil {
				return rerr
			}
			fe, herr := hashRegularFile(p, filepath.ToSlash(rel))
			if herr != nil {
				return herr
			}
			entries = append(entries, fe)
			return nil
		})
		if walkErr != nil {
			return Manifest{}, walkErr
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	m := Manifest{
		SchemaVersion: ManifestSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		Root:          clean,
		Files:         entries,
	}
	m.Digest = computeDigest(entries)
	return m, nil
}

func hashRegularFile(absPath, relPath string) (FileEntry, error) {
	f, err := securefile.OpenRegularNonblocking(absPath)
	if err != nil {
		return FileEntry{}, fmt.Errorf("integrity: open %q: %w", absPath, err)
	}
	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil {
		return FileEntry{}, fmt.Errorf("integrity: stat fd %q: %w", absPath, err)
	}
	if !st.Mode().IsRegular() {
		return FileEntry{}, fmt.Errorf("integrity: %q changed to non-regular file", absPath)
	}
	if st.Size() > maxHashedFileBytes {
		return FileEntry{}, fmt.Errorf("integrity: %q exceeds %d byte cap", absPath, maxHashedFileBytes)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxHashedFileBytes+1))
	if err != nil {
		return FileEntry{}, fmt.Errorf("integrity: read %q: %w", absPath, err)
	}
	if n > maxHashedFileBytes {
		return FileEntry{}, fmt.Errorf("integrity: %q exceeded cap during read", absPath)
	}
	return FileEntry{
		Path:   relPath,
		Size:   n,
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func computeDigest(entries []FileEntry) string {
	h := sha256.New()
	_, _ = h.Write([]byte("watchman-mcp-integrity-v1\x00"))
	for _, e := range entries {
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00%s\n", e.Path, e.Size, e.SHA256)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// CanonicalBytes serializes m deterministically for storage and detached signing.
func (m Manifest) CanonicalBytes() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Save atomically writes m to path with mode 0o644.
func Save(m Manifest, path string) error {
	b, err := m.CanonicalBytes()
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Clean(path), b, 0o644)
}

// Load reads and strictly validates a manifest file (including its aggregate digest).
func Load(path string) (Manifest, error) {
	raw, err := securefile.Read(filepath.Clean(path), securefile.Options{MaxBytes: 16 * 1024 * 1024, RejectSymlink: true})
	if err != nil {
		return Manifest{}, fmt.Errorf("integrity: read manifest: %w", err)
	}
	return Parse(raw)
}

// Parse validates raw manifest JSON and rejects digest mismatches.
func Parse(raw []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("integrity: decode manifest: %w", err)
	}
	if m.SchemaVersion != ManifestSchemaVersion {
		return Manifest{}, fmt.Errorf("integrity: unsupported schema_version %d", m.SchemaVersion)
	}
	want := computeDigest(m.Files)
	if m.Digest != want {
		return Manifest{}, fmt.Errorf("integrity: manifest digest mismatch (stored %s != computed %s)", m.Digest, want)
	}
	return m, nil
}

// Verify compares current files under target (or m.Root when target is empty)
// against m and reports modified, missing, added, and refused paths.
func Verify(m Manifest, target string) VerificationResult {
	root := strings.TrimSpace(target)
	if root == "" {
		root = m.Root
	}
	res := VerificationResult{Digest: m.Digest}
	cur, err := Generate(root)
	if err != nil {
		res.Refused = append(res.Refused, err.Error())
		return res
	}
	wantMap := make(map[string]FileEntry, len(m.Files))
	for _, e := range m.Files {
		wantMap[e.Path] = e
	}
	gotMap := make(map[string]FileEntry, len(cur.Files))
	for _, e := range cur.Files {
		gotMap[e.Path] = e
	}
	for p, we := range wantMap {
		ge, ok := gotMap[p]
		if !ok {
			res.Missing = append(res.Missing, p)
			continue
		}
		res.Checked++
		if ge.SHA256 != we.SHA256 || ge.Size != we.Size {
			res.Modified = append(res.Modified, p)
		}
	}
	for p := range gotMap {
		if _, ok := wantMap[p]; !ok {
			res.Added = append(res.Added, p)
		}
	}
	sort.Strings(res.Modified)
	sort.Strings(res.Missing)
	sort.Strings(res.Added)
	res.OK = len(res.Modified) == 0 && len(res.Missing) == 0 && len(res.Added) == 0 && len(res.Refused) == 0
	return res
}

// Sign writes a detached Ed25519 signature over the exact manifest file bytes.
func Sign(manifestPath, sigPath string, priv ed25519.PrivateKey) error {
	if sigPath == "" {
		sigPath = manifestPath + signing.SigExtension
	}
	raw, err := securefile.Read(filepath.Clean(manifestPath), securefile.Options{MaxBytes: 16 * 1024 * 1024, RejectSymlink: true})
	if err != nil {
		return fmt.Errorf("integrity: read manifest to sign: %w", err)
	}
	if _, err := Parse(raw); err != nil {
		return err
	}
	sig, err := signing.SignBytes(raw, priv)
	if err != nil {
		return err
	}
	return signing.SaveSignature(sig, sigPath)
}

// VerifySignature verifies a manifest's detached Ed25519 signature in memory
// and parses the verified bytes without TOCTOU re-reads.
func VerifySignature(manifestPath, sigPath string, pub ed25519.PublicKey) (Manifest, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Manifest{}, errors.New("integrity: invalid Ed25519 public key length")
	}
	if sigPath == "" {
		sigPath = manifestPath + signing.SigExtension
	}
	raw, err := signing.LoadAndVerifyFile(manifestPath, sigPath, pub)
	if err != nil {
		return Manifest{}, fmt.Errorf("integrity: signature check failed: %w", err)
	}
	return Parse(raw)
}
