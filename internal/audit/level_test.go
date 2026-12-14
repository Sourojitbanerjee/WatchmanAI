// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

func TestLevelFilteringSuppressesLowSeverity(t *testing.T) {
	var buf bytes.Buffer
	log, err := New(Options{Format: "json", Stream: &buf, IncludeAllowed: true, Level: "error"})
	if err != nil {
		t.Fatal(err)
	}
	log.Log(Event{Type: "fetch_allow", Verdict: decision.VerdictAllow})
	if buf.Len() != 0 {
		t.Fatalf("info event logged at error level: %s", buf.String())
	}
	log.Log(Event{Type: "killswitch_activated", Verdict: decision.VerdictKillSwitch})
	if !strings.Contains(buf.String(), "killswitch_activated") {
		t.Fatalf("error event filtered: %s", buf.String())
	}
}

func TestDefaultLevelKeepsInfoEvents(t *testing.T) {
	var buf bytes.Buffer
	log, err := New(Options{Format: "json", Stream: &buf, IncludeAllowed: true})
	if err != nil {
		t.Fatal(err)
	}
	log.Log(Event{Type: "fetch_allow", Verdict: decision.VerdictAllow})
	if buf.Len() == 0 {
		t.Fatal("default configuration must keep info events")
	}
}
