package ui

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestCaseQuestionAPI(t *testing.T) {
	s, h, st := storeServer(t)
	f := collect.Facts{Host: collect.Host{Hostname: "web", Kernel: "Linux"}, Processes: []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x"}}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web", StartedAt: time.Now()}, f, nil); err != nil {
		t.Fatal(err)
	}
	model := &scriptedAI{replies: []string{`{"answer":"/tmp/.x runs on web.","sources":["S1"],"checks":[{"check":"file_info","host":"web","arg":"/tmp/.x","why":"Shows who wrote it."}]}`}}
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return model, nil }
	var got struct{ Answer scan.CaseAnswer }
	rec := do(t, h, "POST", "/api/questions", s.Token(), testAddr, `{"host":"web","question":"What is /tmp/.x?"}`)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || len(got.Answer.Sources) != 1 || len(got.Answer.Checks) != 1 {
		t.Fatalf("ask = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, "GET", "/api/questions?scope=host:web", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), "/tmp/.x runs on web.") {
		t.Errorf("list: %s", rec.Body.String())
	}
	// The suggestion waits for approval once the person asks for it.
	if rec := do(t, h, "GET", "/api/investigations?scope=host:web", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), `"investigation":null`) {
		t.Errorf("before: %s", rec.Body.String())
	}
	rec = do(t, h, "POST", "/api/investigations/propose", s.Token(), testAddr, `{"host":"web","checks":[{"check":"file_info","host":"web","arg":"/tmp/.x","why":"Shows who wrote it."},{"check":"file_info","host":"web","arg":"/etc/shadow","why":"x"}]}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"proposed"`) || strings.Contains(rec.Body.String(), `"arg":"/etc/shadow"`) || !strings.Contains(rec.Body.String(), `"results":[]`) {
		t.Errorf("propose = %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range [][2]string{
		{"/api/questions", `{"host":"web","question":""}`}, {"/api/questions", `{"question":"x"}`},
		{"/api/investigations/propose", `{"host":"web","checks":[]}`}, {"/api/investigations/propose", `{"host":"web","checks":[{"check":"nope","host":"web","why":"x"}]}`},
	} {
		if rec := do(t, h, "POST", c[0], s.Token(), testAddr, c[1]); rec.Code != 400 {
			t.Errorf("%s %s = %d", c[0], c[1], rec.Code)
		}
	}
	// A model that gives nothing usable leaves the records to read.
	model.replies = []string{`{"answer":"web is clean.","sources":["S1"]}`}
	rec = do(t, h, "POST", "/api/questions", s.Token(), testAddr, `{"host":"web","question":"What is /tmp/.x?"}`)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "web is clean") || !strings.Contains(rec.Body.String(), `"error":`) || !strings.Contains(rec.Body.String(), `/tmp/.x`) {
		t.Errorf("unusable answer = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, "POST", "/api/questions", s.Token(), testAddr, `{"host":"nope","question":"x?"}`); rec.Code != 404 {
		t.Errorf("unknown host = %d", rec.Code)
	}
}
