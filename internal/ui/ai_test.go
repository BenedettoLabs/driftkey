package ui

import (
	"context"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
)

type fakeAI struct{}

func (fakeAI) Complete(context.Context, ai.Request) (string, error) {
	return `{"summary":"Looks like a normal web server.","review":[{"id":"R1","name":"tcp 0.0.0.0:22","recommendation":"normal","reason":"SSH server"}]}`, nil
}
func (fakeAI) Name() string { return "fake/m" }

func TestAIEndpoints(t *testing.T) {
	s, h, _ := storeServer(t)
	if rec := do(t, h, "GET", "/api/info", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), `"ai":{"available":false,"configured":false,"mode":"own"}`) {
		t.Errorf("info without AI: %s", rec.Body.String())
	}
	if rec := do(t, h, "POST", "/api/scans/1/ai", s.Token(), testAddr, ""); rec.Code != 400 {
		t.Errorf("explain without AI = %d %s", rec.Code, rec.Body.String())
	}
	s.opts.Config.AI.Provider = "openai"
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return fakeAI{}, nil }
	if rec := do(t, h, "GET", "/api/info", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), `"model":"fake/m"`) {
		t.Errorf("info with AI: %s", rec.Body.String())
	}
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	if rec := do(t, h, "POST", "/api/scans/999/ai", s.Token(), testAddr, ""); rec.Code != 404 {
		t.Errorf("unknown scan = %d", rec.Code)
	}
	rec := do(t, h, "POST", "/api/scans/1/ai", s.Token(), testAddr, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Looks like a normal web server.") {
		t.Fatalf("explain = %d %s", rec.Code, rec.Body.String())
	}
	if rec = do(t, h, "GET", "/api/scans/1", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), `"ai":{"summary":"Looks like a normal web server."`) {
		t.Errorf("scan without saved report: %s", rec.Body.String())
	}
	rec = do(t, h, "GET", "/api/hosts/web/baseline?status=review", s.Token(), testAddr, "")
	if !strings.Contains(rec.Body.String(), `"recommendation":"normal"`) {
		t.Errorf("no AI hint on review items: %s", rec.Body.String())
	}
	if rec = do(t, h, "POST", "/api/scans/1/ai", "wrong", testAddr, ""); rec.Code != 401 {
		t.Errorf("no token = %d", rec.Code)
	}
}
