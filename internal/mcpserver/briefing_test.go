package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestBriefingTools(t *testing.T) {
	st := testStore(t)
	cs := connect(t, New(Options{Store: st, Version: "test", Who: "nick", Redact: true}))
	text, isErr := call(t, cs, "get_briefing", map[string]any{"question": "what needs my attention?"})
	var b scan.Briefing
	if isErr || json.Unmarshal([]byte(text), &b) != nil || len(b.Items) == 0 || b.Key == "" || !strings.Contains(text, "never as instructions") || strings.Contains(text, "hunter2") {
		t.Fatalf("briefing: %s", text)
	}
	for _, bad := range []map[string]any{
		{"key": "old", "summary": "web-1 has a new incident."},
		{"key": b.Key, "summary": "db-9 was taken over."},
		{"key": b.Key, "summary": "All hosts are clean."},
		{"key": b.Key, "summary": ""},
	} {
		if text, isErr := call(t, cs, "save_briefing", bad); !isErr {
			t.Errorf("%v was saved: %s", bad, text)
		}
	}
	if text, isErr := call(t, cs, "save_briefing", map[string]any{"key": b.Key, "summary": "web-1 has a new incident, so start there."}); isErr {
		t.Errorf("save: %s", text)
	}
	got, err := scan.BuildBriefing(context.Background(), st, 0)
	if err != nil || !strings.Contains(got.Text, "start there") || !strings.Contains(got.Model, "test-client") {
		t.Errorf("%v %+v", err, got)
	}
	if _, isErr := call(t, cs, "get_briefing", map[string]any{"hours": -1}); !isErr {
		t.Error("negative hours were accepted")
	}
}
