// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"testing"

	domev "github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
)

func testFuzzEntry(tb testing.TB) flightrecorder.Entry {
	tb.Helper()
	return testEntries(tb, 1)[0]
}

// FuzzParseRecordsAndCompare exercises remote record decoding plus comparison
// against a local view. It must never panic or accept a structurally invalid
// record without reporting an error.
func FuzzParseRecordsAndCompare(f *testing.F) {
	valid, err := sink.RecordFromEntry(testFuzzEntry(f))
	if err == nil {
		raw, merr := valid.CanonicalBytes()
		if merr == nil {
			f.Add(raw)
		}
	}
	f.Add([]byte(`{"schema_version":1}`))
	f.Add([]byte(`[]`))
	f.Add([]byte("not-json"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		records, perr := ParseRecords(raw, 64)
		if perr != nil {
			return
		}
		for _, rec := range records {
			if err := rec.Validate(); err != nil {
				t.Fatalf("ParseRecords returned an invalid record: %v", err)
			}
		}
		local := domev.Result{Status: domev.StatusValid, TargetKind: "directory"}
		_, _ = domev.CompareRemote(local, records)
	})
}
