package ui

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

type storyAI struct{ err error }

func (f storyAI) Complete(context.Context, ai.Request) (string, error) {
	return `{"summary":"The same key went onto two hosts.","steps":[{"event":"E1","meaning":"first"}],"confidence":"medium"}`, f.err
}
func (storyAI) Name() string { return "fake/story" }

func TestIncidents(t *testing.T) {
	s, h, st := storeServer(t)
	var fail error
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return storyAI{fail}, nil }
	// A first scan, then a key appears: the same one on a and b.
	for _, name := range []string{"a", "b", "c"} {
		facts := collect.Facts{Host: collect.Host{Hostname: name, Kernel: "Linux"}}
		if _, err := scan.Process(context.Background(), st, scan.Meta{Target: name, StartedAt: time.Now().Add(-time.Hour)}, facts, nil); err != nil {
			t.Fatal(err)
		}
		key := "SHA256:attacker"
		if name == "c" {
			key = "SHA256:own"
		}
		facts.Keys = []collect.AuthKey{{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: key}}
		if _, err := scan.Process(context.Background(), st, scan.Meta{Target: name, StartedAt: time.Now()}, facts, nil); err != nil {
			t.Fatal(err)
		}
	}
	type reply struct {
		Incidents []incident.Incident
		Stories   map[string]*agent.Story
		Failed    map[string]string
		AI        bool
	}
	get := func() reply {
		rec := do(t, h, "GET", "/api/incidents", s.Token(), testAddr, "")
		var r reply
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
			t.Fatalf("incidents = %d %s", rec.Code, rec.Body.String())
		}
		return r
	}
	r := get()
	if len(r.Incidents) != 1 || len(r.Incidents[0].Hosts) != 2 || !r.AI || len(r.Stories) != 0 {
		t.Fatalf("reply %+v", r)
	}
	id := r.Incidents[0].ID

	if rec := do(t, h, "POST", "/api/incidents/nope/story", s.Token(), testAddr, ""); rec.Code != 404 {
		t.Errorf("unknown incident: %d", rec.Code)
	}
	fail = errors.New("model down")
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return storyAI{fail}, nil }
	do(t, h, "POST", "/api/incidents/"+id+"/story", s.Token(), testAddr, "")
	s.background.Wait()
	if r := get(); r.Failed[id] != "model down" || len(r.Stories) != 0 {
		t.Fatalf("failure not reported: %+v", r)
	}
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return storyAI{}, nil }
	if rec := do(t, h, "POST", "/api/incidents/"+id+"/story", s.Token(), testAddr, ""); rec.Code != 200 {
		t.Fatalf("tell = %d %s", rec.Code, rec.Body.String())
	}
	s.background.Wait()
	r = get()
	if st := r.Stories[id]; st == nil || st.Summary == "" || st.Model != "fake/story" || len(r.Failed) != 0 {
		t.Fatalf("story not saved: %+v", r)
	}

	rec := do(t, h, "GET", "/api/incidents/"+id+"/report", s.Token(), testAddr, "")
	var rep struct{ Markdown, Filename string }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &rep) != nil {
		t.Fatalf("report = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rep.Markdown, "The same key went onto two hosts.") || !strings.HasPrefix(rep.Filename, "incident-") {
		t.Errorf("report %+v", rep)
	}
	if rec := do(t, h, "GET", "/api/incidents/"+id[:6]+"/report", s.Token(), testAddr, ""); rec.Code != 404 {
		t.Errorf("a partial ID was accepted: %d", rec.Code)
	}
}
