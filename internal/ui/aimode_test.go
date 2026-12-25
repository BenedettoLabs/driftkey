package ui

import (
	"context"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
)

type countingAI struct {
	fakeAI
	calls *int
}

func (c countingAI) Complete(ctx context.Context, r ai.Request) (string, error) {
	*c.calls++
	return c.fakeAI.Complete(ctx, r)
}

func TestAIMode(t *testing.T) {
	s, h, _ := storeServer(t)
	calls := 0
	s.opts.Config.AI.Provider = "openai"
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return countingAI{calls: &calls}, nil }
	info := func() string { return do(t, h, "GET", "/api/info", s.Token(), testAddr, "").Body.String() }
	if got := info(); !strings.Contains(got, `"mode":"builtin"`) || !strings.Contains(got, `"configured":true`) {
		t.Errorf("default with a model: %s", got)
	}
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	s.background.Wait()
	for _, bad := range []string{`{"mode":"none"}`, `{}`} {
		if rec := do(t, h, "PUT", "/api/settings/ai", s.Token(), testAddr, bad); rec.Code != 400 {
			t.Errorf("%s = %d", bad, rec.Code)
		}
	}
	if rec := do(t, h, "PUT", "/api/settings/ai", "wrong", testAddr, `{"mode":"own"}`); rec.Code != 401 {
		t.Errorf("no token = %d", rec.Code)
	}
	rec := do(t, h, "PUT", "/api/settings/ai", s.Token(), testAddr, `{"mode":"own"}`)
	if got := rec.Body.String(); rec.Code != 200 || !strings.Contains(got, `"configured":false`) || !strings.Contains(got, `"available":true`) {
		t.Errorf("own = %d %s", rec.Code, got)
	}

	// No path reaches the model now.
	before := calls
	for _, c := range [][3]string{
		{"POST", "/api/scans/1/ai", ""},
		{"POST", "/api/ask", `{"question":"which hosts listen on 22?"}`},
		{"POST", "/api/hosts/web/profile", `{}`},
		{"POST", "/api/briefing/summary", `{}`},
		{"POST", "/api/questions", `{"host":"web","question":"what is port 22?"}`},
	} {
		if rec := do(t, h, c[0], c[1], s.Token(), testAddr, c[2]); rec.Code != 400 {
			t.Errorf("%s = %d %s", c[1], rec.Code, rec.Body.String())
		}
	}
	if s.explainQueued(context.Background(), 1) {
		t.Error("a scheduled explanation ran")
	}
	s.startProfile(1, 1)
	s.background.Wait()
	if calls != before {
		t.Errorf("the model was called %d times", calls-before)
	}

	do(t, h, "PUT", "/api/settings/ai", s.Token(), testAddr, `{"mode":"both"}`)
	if rec := do(t, h, "POST", "/api/scans/1/ai", s.Token(), testAddr, ""); rec.Code != 200 || calls == before {
		t.Errorf("both = %d %s", rec.Code, rec.Body.String())
	}
}
