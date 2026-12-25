package ui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestBriefingAPI(t *testing.T) {
	s, h, _ := storeServer(t)
	model := &scriptedAI{replies: []string{`{"summary":[{"text":"web cannot be looked at first.","items":["B1"]},{"text":"Nothing to worry about.","items":["B1"]}]}`}}
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	s.background.Wait()
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return model, nil }
	get := func(path string) *scan.Briefing {
		var got struct{ Briefing *scan.Briefing }
		rec := do(t, h, "GET", path, s.Token(), testAddr, "")
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Briefing == nil {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body.String())
		}
		return got.Briefing
	}
	b := get("/api/briefing")
	if len(b.Items) == 0 || b.Counts.Scanned != 1 {
		t.Fatalf("%+v", b)
	}
	rec := do(t, h, "POST", "/api/briefing/summary", s.Token(), testAddr, `{}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "web cannot be looked at first.") || strings.Contains(rec.Body.String(), "Nothing to worry") {
		t.Errorf("summary = %d %s", rec.Code, rec.Body.String())
	}
	mark, _ := json.Marshal(b.Mark)
	if rec := do(t, h, "POST", "/api/briefing/read", s.Token(), testAddr, string(mark)); rec.Code != 200 {
		t.Errorf("read = %d %s", rec.Code, rec.Body.String())
	}
	if b := get("/api/briefing"); len(b.Items) != 0 || !b.FromMark {
		t.Errorf("after reading: %+v", b)
	}
	if b := get("/api/briefing?hours=24"); len(b.Items) == 0 {
		t.Error("the last 24 hours are empty")
	}
	for _, c := range [][3]string{{"GET", "/api/briefing?hours=x", ""}, {"GET", "/api/briefing?hours=-1", ""}, {"POST", "/api/briefing/read", `{}`}, {"POST", "/api/briefing/summary", `{"hours":99999}`}} {
		if rec := do(t, h, c[0], c[1], s.Token(), testAddr, c[2]); rec.Code != 400 {
			t.Errorf("%s %s = %d", c[1], c[2], rec.Code)
		}
	}
	if rec := do(t, h, "POST", "/api/briefing/summary", s.Token(), testAddr, `{}`); rec.Code != 409 {
		t.Errorf("summary of nothing = %d", rec.Code)
	}
}
