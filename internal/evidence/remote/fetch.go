// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

const (
	defaultFetchMaxBytes   = int64(64 * 1024 * 1024)
	defaultFetchMaxRecords = 1_000_000
)

// ErrInvalidRecords reports remote records that fail structural or hash
// validation. Callers must treat this as tampering, not as a transport failure.
var ErrInvalidRecords = errors.New("evidence fetch: remote records are invalid or tampered")

// FetchConfig configures a read-only retrieval of preserved remote records.
type FetchConfig struct {
	Endpoint    *Endpoint
	BearerToken string
	MaxBytes    int64
	MaxRecords  int
}

// FetchRecords retrieves remote-preserved envelope records over authenticated
// HTTPS. It is read-only: it never creates queue directories or writes evidence.
func FetchRecords(ctx context.Context, cfg FetchConfig) ([]sink.Record, error) {
	if cfg.Endpoint == nil {
		return nil, fmt.Errorf("evidence fetch: endpoint is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultFetchMaxBytes
	}
	maxRecords := cfg.MaxRecords
	if maxRecords <= 0 {
		maxRecords = defaultFetchMaxRecords
	}

	reqURL := cfg.Endpoint.URL()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("evidence fetch: build request: %w", err)
	}
	req.Header.Set("Accept", "application/x-ndjson, application/json")
	req.Header.Set("User-Agent", "watchman-evidence-verifier/1")
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	}

	resp, err := cfg.Endpoint.Client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("evidence fetch: %w", sanitizeTransportError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("evidence fetch: read response: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("evidence fetch: response exceeds %d bytes", maxBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("evidence fetch: remote returned HTTP %d", resp.StatusCode)
	}
	return ParseRecords(raw, maxRecords)
}

// ParseRecords decodes remote records as a JSON array, a single JSON object, or
// newline-delimited JSON objects. Records are strictly validated.
func ParseRecords(raw []byte, maxRecords int) ([]sink.Record, error) {
	if maxRecords <= 0 {
		maxRecords = defaultFetchMaxRecords
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("evidence fetch: empty remote response")
	}
	var records []sink.Record
	if trimmed[0] == '[' {
		if err := jsonscan.DecodeStrict(trimmed, &records); err != nil {
			return nil, fmt.Errorf("%w: invalid record array: %v", ErrInvalidRecords, err)
		}
	} else {
		for _, line := range bytes.Split(trimmed, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var rec sink.Record
			if err := jsonscan.DecodeStrict(line, &rec); err != nil {
				return nil, fmt.Errorf("%w: invalid record line: %v", ErrInvalidRecords, err)
			}
			records = append(records, rec)
			if len(records) > maxRecords {
				return nil, fmt.Errorf("evidence fetch: remote returned more than %d records", maxRecords)
			}
		}
	}
	if len(records) > maxRecords {
		return nil, fmt.Errorf("evidence fetch: remote returned more than %d records", maxRecords)
	}
	for i, rec := range records {
		if err := rec.Validate(); err != nil {
			return nil, fmt.Errorf("%w: record %d: %v", ErrInvalidRecords, i, err)
		}
	}
	return records, nil
}

// LoadRecordsPath loads remote records from an exported file or a directory of
// `*.jsonl` files. It is fully offline and never writes anything.
func LoadRecordsPath(path string, maxRecords int) ([]sink.Record, error) {
	if maxRecords <= 0 {
		maxRecords = defaultFetchMaxRecords
	}
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return nil, fmt.Errorf("evidence fetch: remote records path is required")
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, fmt.Errorf("evidence fetch: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("evidence fetch: symlink %q refused", clean)
	}

	var files []string
	if info.IsDir() {
		entries, derr := os.ReadDir(clean)
		if derr != nil {
			return nil, derr
		}
		for _, de := range entries {
			if de.IsDir() || de.Type()&os.ModeSymlink != 0 {
				continue
			}
			if strings.HasSuffix(strings.ToLower(de.Name()), ".jsonl") || strings.HasSuffix(strings.ToLower(de.Name()), ".json") {
				files = append(files, filepath.Join(clean, de.Name()))
			}
		}
		sort.Strings(files)
		if len(files) == 0 {
			return nil, fmt.Errorf("evidence fetch: no .json/.jsonl record files in %q", clean)
		}
	} else if info.Mode().IsRegular() {
		files = []string{clean}
	} else {
		return nil, fmt.Errorf("evidence fetch: %q is not a regular file or directory", clean)
	}

	var all []sink.Record
	for _, file := range files {
		raw, rerr := securefile.Read(file, securefile.Options{
			MaxBytes:        defaultFetchMaxBytes,
			DisallowedPerms: securefile.DisallowGroupOrWorldWrite,
			RejectSymlink:   true,
		})
		if rerr != nil {
			return nil, fmt.Errorf("evidence fetch: read %q: %w", file, rerr)
		}
		recs, perr := ParseRecords(raw, maxRecords)
		if perr != nil {
			return nil, fmt.Errorf("%s: %w", file, perr)
		}
		all = append(all, recs...)
		if len(all) > maxRecords {
			return nil, fmt.Errorf("evidence fetch: more than %d records loaded", maxRecords)
		}
	}
	return all, nil
}
