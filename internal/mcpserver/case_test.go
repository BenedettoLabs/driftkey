package mcpserver

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestCaseIndicators(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/dk.db", "90d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clean := collect.Facts{Host: collect.Host{Kernel: "Linux"}}
	bad := clean
	bad.Processes = []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x", Cmdline: "/tmp/.x http://u:hunter2secret@203.0.113.9/"}}
	// Enough distinct values to need cutting.
	for i := range 900 {
		bad.Cron = append(bad.Cron, collect.CronEntry{Source: "/etc/crontab", User: "root", Schedule: "@daily",
			Command: "/tmp/" + strings.Repeat("y", 80) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))})
	}
	for _, host := range []string{"a", "b"} {
		for i, f := range []collect.Facts{clean, bad} {
			if _, err := scan.Process(ctx, st, scan.Meta{Target: host, StartedAt: time.Now().Add(time.Duration(i-2) * time.Hour)}, f, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil || len(incs) == 0 {
		t.Fatalf("no incident: %v", err)
	}
	cs := connect(t, New(Options{Store: st, Who: "nick", Redact: true}))
	text, isErr := call(t, cs, "case_indicators", map[string]any{"id": incs[0].ID})
	if isErr || !strings.Contains(text, `"/tmp/.x"`) || !strings.Contains(text, "203.0.113.9") || !strings.Contains(text, "seen in this case") ||
		strings.Contains(text, "hunter2secret") || !strings.Contains(text, "indicators_not_shown") || len(text) > maxCaseOutput {
		t.Errorf("%v %d %.2000s", isErr, len(text), text)
	}
	text, isErr = call(t, cs, "case_indicators", map[string]any{"host": "a"})
	if isErr || !strings.Contains(text, `"host:a"`) || !strings.Contains(text, "203.0.113.9") || strings.Contains(text, "hunter2secret") || strings.Contains(text, `"b"`) {
		t.Errorf("host case: %v %.2000s", isErr, text)
	}
	for _, in := range []map[string]any{{}, {"host": "a", "id": incs[0].ID}, {"host": "nobody"}} {
		if text, isErr := call(t, cs, "case_indicators", in); !isErr {
			t.Errorf("%v accepted: %.300s", in, text)
		}
	}
	var logged int
	acts, err := st.ActivitySince(ctx, 0, 100)
	if err == nil {
		logged = len(acts)
	}
	if logged < 2 {
		t.Errorf("logged %d calls, %v", logged, err)
	}
}
