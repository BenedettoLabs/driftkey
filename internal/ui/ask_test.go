package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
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
			var body struct{ Answer scan.Answer }
			a := &body.Answer
			if json.Unmarshal(rec.Body.Bytes(), &body) != nil || a.Result == nil || a.Result.Total != 1 || a.Result.Rows[0].Host != "web" {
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

func TestActivityAPI(t *testing.T) {
	s, h, st := storeServer(t)
	id, err := st.LogActivity(context.Background(), store.Activity{Who: "nick", Client: "x", Tool: "search_fleet", Summary: "2 found",
		Input: json.RawMessage(`{"question":"q"}`), Result: json.RawMessage(`{"search":"s"}`)})
	if err != nil {
		t.Fatal(err)
	}
	rec := do(t, h, "GET", "/api/activity", s.Token(), testAddr, "")
	var list struct{ Activity []store.Activity }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list.Activity) != 1 || list.Activity[0].Result != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, "GET", fmt.Sprintf("/api/activity?after=%d", id), s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), `"activity":[]`) {
		t.Errorf("after: %s", rec.Body.String())
	}
	if rec := do(t, h, "GET", fmt.Sprintf("/api/activity/%d", id), s.Token(), testAddr, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"search":"s"`) {
		t.Errorf("item: %d %s", rec.Code, rec.Body.String())
	}
	for path, code := range map[string]int{"/api/activity/999": 404, "/api/activity/x": 400} {
		if rec := do(t, h, "GET", path, s.Token(), testAddr, ""); rec.Code != code {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
	if _, err := st.LogActivity(context.Background(), store.Activity{Who: "nick", Session: "s", Thread: "Ports", Question: "q", Tool: "save_answer",
		Input: json.RawMessage(`{"answer":"web-1."}`)}); err != nil {
		t.Fatal(err)
	}
	rec = do(t, h, "GET", "/api/assistant", s.Token(), testAddr, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"title":"Ports"`) || !strings.Contains(rec.Body.String(), `"answer":"web-1."`) {
		t.Errorf("threads: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, "GET", "/api/activity", "", testAddr, ""); rec.Code != 401 {
		t.Errorf("no token = %d", rec.Code)
	}
}

// scriptedAI replies in turn and keeps the requests.
type scriptedAI struct {
	replies []string
	reqs    []ai.Request
}

func (p *scriptedAI) Complete(_ context.Context, r ai.Request) (string, error) {
	p.reqs = append(p.reqs, r)
	if len(p.replies) == 0 {
		return "", fmt.Errorf("no more replies")
	}
	out := p.replies[0]
	p.replies = p.replies[1:]
	return out, nil
}
func (p *scriptedAI) Name() string { return "fake/model" }

func TestAskRecordsTopics(t *testing.T) {
	s, h, st := storeServer(t)
	facts := collect.Facts{Host: collect.Host{Hostname: "web", Kernel: "Linux"},
		Users: []collect.User{{Name: "backdoor", UID: 1001, Shell: "/bin/bash"}}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web", StartedAt: time.Now()}, facts, nil); err != nil {
		t.Fatal(err)
	}
	p := &scriptedAI{replies: []string{
		`{"understood":"accounts","query":{"kind":"user","match":[{"field":"uid","op":"gt","value":"999"}]}}`,
		`{"answer":"web has one new account, backdoor."}`,
		`{"understood":"shell","query":{"kind":"user","match":[{"field":"name","op":"equals","value":"backdoor"}]}}`,
		`{"answer":"It uses /bin/bash."}`,
	}}
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return p, nil }
	rec := do(t, h, "POST", "/api/ask", s.Token(), testAddr, `{"question":"Any odd accounts?"}`)
	var r1 struct{ Topic string }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r1) != nil || r1.Topic != "Any odd accounts?" {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var th struct{ Threads []mcpserver.Thread }
	_ = json.Unmarshal(do(t, h, "GET", "/api/assistant", s.Token(), testAddr, "").Body.Bytes(), &th)
	if len(th.Threads) != 1 || th.Threads[0].Client != DashboardClient || th.Threads[0].Asks[0].Answer != "web has one new account, backdoor." {
		t.Fatalf("topic: %+v", th.Threads)
	}
	// A follow-up in that topic carries the earlier exchange to the model.
	key := th.Threads[0].Key
	rec = do(t, h, "POST", "/api/ask", s.Token(), testAddr, `{"question":"What shell does it use?","topic":"`+key+`"}`)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(p.reqs[2].User, "A: web has one new account, backdoor.") {
		t.Errorf("follow-up lacks context: %s", p.reqs[2].User)
	}
	_ = json.Unmarshal(do(t, h, "GET", "/api/assistant", s.Token(), testAddr, "").Body.Bytes(), &th)
	if len(th.Threads) != 1 || len(th.Threads[0].Asks) != 2 || th.Threads[0].Asks[1].Answer != "It uses /bin/bash." {
		t.Errorf("follow-up topic: %+v", th.Threads)
	}
	if rec := do(t, h, "POST", "/api/ask", s.Token(), testAddr, `{"question":"x","topic":"nope"}`); rec.Code != 404 {
		t.Errorf("unknown topic = %d", rec.Code)
	}
}

func TestBuiltSearchIsKept(t *testing.T) {
	s, h, st := storeServer(t)
	if rec := do(t, h, "POST", "/api/ask", s.Token(), testAddr, `{"query":{"kind":"user"}}`); rec.Code != 200 {
		t.Fatalf("search = %d %s", rec.Code, rec.Body.String())
	}
	list, err := st.ActivitySince(context.Background(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]bool{}
	for _, a := range list {
		if a.Thread != "Searches without AI" || a.Question == "" || a.Error != "" {
			t.Errorf("activity = %+v", a)
		}
		tools[a.Tool] = true
	}
	if !tools["search_fleet"] || !tools["save_answer"] {
		t.Errorf("tools = %v", tools)
	}
}
