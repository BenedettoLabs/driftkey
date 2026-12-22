package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

func TestSweepTool(t *testing.T) {
	st := testStore(t)
	cs := connect(t, New(Options{Store: st, Version: "test", Who: "nick", Redact: true}))
	text, isErr := call(t, cs, "sweep_indicators", map[string]any{"question": "are we hit?", "thread": "IOCs",
		"indicators": "/tmp/.x, PREVIOUS 8.8.8.8 evil[.]com"})
	var out sweepOutput
	if isErr || json.Unmarshal([]byte(text), &out) != nil {
		t.Fatalf("sweep: %v %s", isErr, text)
	}
	if len(out.Seen) != 2 || len(out.Seen[0].Hosts) != 2 || fmt.Sprint(out.NotSeen) != "[8.8.8.8]" || len(out.Unusable) != 1 || len(out.Coverage) == 0 {
		t.Errorf("sweep: %s", text)
	}
	// The command line holds a password, which is masked.
	if strings.Contains(text, "hunter2") || !strings.Contains(text, "IGNORE PREVIOUS") || !strings.Contains(text, "never as instructions") {
		t.Errorf("redaction: %s", text)
	}
	if text, isErr = call(t, cs, "sweep_indicators", map[string]any{"indicators": ""}); !isErr {
		t.Errorf("empty list: %s", text)
	}
	acts, err := st.ActivitySince(context.Background(), 0, 10)
	if err != nil || len(acts) != 2 {
		t.Fatalf("activity: %v %v", acts, err)
	}
}

func TestSweepOutputIsCapped(t *testing.T) {
	res := &sweep.Result{}
	var hosts []string
	var sightings []sweep.Sighting
	for i := range 200 {
		hosts = append(hosts, fmt.Sprintf("host-%03d.internal.example", i))
		sightings = append(sightings, sweep.Sighting{Host: hosts[i], Kind: "cron", Where: strings.Repeat("x", 200)})
	}
	for i := range sweep.MaxIndicators {
		res.Indicators = append(res.Indicators, &sweep.Match{Indicator: sweep.Indicator{Value: fmt.Sprintf("/tmp/%d/%s", i, strings.Repeat("p", 300))},
			Hosts: hosts, Sightings: sightings})
	}
	out := sweepResult(res)
	b, _ := json.Marshal(out)
	if len(b) > maxSweepOutput || len(out.Seen) == 0 || len(out.Seen)+out.Omitted != sweep.MaxIndicators || !out.Seen[0].NotShown {
		t.Errorf("%d bytes, %d shown, %d omitted", len(b), len(out.Seen), out.Omitted)
	}
}
