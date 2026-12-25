package ui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestHuntAPI(t *testing.T) {
	s, h, _ := storeServer(t)
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	s.background.Wait()
	if rec := do(t, h, "GET", "/api/hunt", s.Token(), testAddr, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"hunt":null`) {
		t.Errorf("no hunt yet = %d %s", rec.Code, rec.Body.String())
	}
	model := &scriptedAI{replies: []string{
		`{"indicators":[],"behaviours":[{"behaviour":"opens SSH","query":{"kind":"listener","match":[{"field":"port","op":"equals","value":"22"}]}}]}`,
		`{"answer":"web listens on port 22."}`}}
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return model, nil }
	var got struct {
		Hunt   scan.Hunt
		Report int64 `json:"report_id"`
	}
	rec := do(t, h, "POST", "/api/hunt", s.Token(), testAddr, `{"report":"It uses /usr/sbin/evild and opens SSH."}`)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Report == 0 || got.Hunt.Text == "" || got.Hunt.Behaviours[0].Status != scan.HuntSeen {
		t.Fatalf("hunt = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, "GET", "/api/hunt", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), "web listens on port 22.") {
		t.Errorf("latest: %s", rec.Body.String())
	}
	if rec := do(t, h, "GET", "/api/assistant", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), scan.HuntQuestion) || !strings.Contains(rec.Body.String(), `"title":"Threat report`) {
		t.Errorf("activity: %s", rec.Body.String())
	}
	for path, code := range map[string]int{"/api/hunt?report=x": 400, "/api/hunt?report=999": 200} {
		if rec := do(t, h, "GET", path, s.Token(), testAddr, ""); rec.Code != code {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
	for _, bad := range []string{`{`, `{"report":" "}`, `{"report":"` + strings.Repeat("a ", 70<<10) + `"}`} {
		if rec := do(t, h, "POST", "/api/hunt", s.Token(), testAddr, bad); rec.Code != 400 {
			t.Errorf("%.20s = %d", bad, rec.Code)
		}
	}
	if rec := do(t, h, "POST", "/api/hunt", "", testAddr, `{"report":"x"}`); rec.Code != 401 {
		t.Errorf("no token = %d", rec.Code)
	}
	// With their own assistant chosen, the model is not asked.
	do(t, h, "PUT", "/api/settings/ai", s.Token(), testAddr, `{"mode":"own"}`)
	asked := len(model.reqs)
	if rec := do(t, h, "POST", "/api/hunt", s.Token(), testAddr, `{"report":"It uses /usr/sbin/evild."}`); rec.Code != 200 || len(model.reqs) != asked {
		t.Errorf("own = %d, asked %d more times", rec.Code, len(model.reqs)-asked)
	}
}
