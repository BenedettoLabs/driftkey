package ui

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestAskAPI(t *testing.T) {
	s, h, st := storeServer(t)
	facts := collect.Facts{Host: collect.Host{Hostname: "web", Kernel: "Linux"},
		Users: []collect.User{{Name: "backdoor", UID: 1001, Shell: "/bin/bash"}}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web", StartedAt: time.Now()}, facts, nil); err != nil {
		t.Fatal(err)
	}
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return nil, ai.ErrNotConfigured }
	for _, c := range []struct {
		body string
		code int
	}{
		{`{}`, 400},
		{`{"question":"who is new?"}`, 400}, // needs AI
		{`{"query":{"kind":"passwords"}}`, 400},
		{`{"query":{"kind":"user","match":[{"field":"uid","op":"gt","value":"999"}]}}`, 200},
	} {
		rec := do(t, h, "POST", "/api/ask", s.Token(), testAddr, c.body)
		if rec.Code != c.code {
			t.Errorf("%s = %d %s", c.body, rec.Code, rec.Body.String())
			continue
		}
		if c.code == 200 {
			var a scan.Answer
			if json.Unmarshal(rec.Body.Bytes(), &a) != nil || a.Result == nil || a.Result.Total != 1 || a.Result.Rows[0].Host != "web" {
				t.Errorf("answer: %s", rec.Body.String())
			}
		}
	}
	if rec := do(t, h, "GET", "/api/ask", s.Token(), testAddr, ""); rec.Code != 200 {
		t.Errorf("schema = %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/api/ask", "", testAddr, `{"query":{"kind":"user"}}`); rec.Code != 401 {
		t.Errorf("no token = %d", rec.Code)
	}
}
