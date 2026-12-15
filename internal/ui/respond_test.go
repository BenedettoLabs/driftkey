package ui

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestRespondAndClose(t *testing.T) {
	s, h, st := storeServer(t)
	ctx := context.Background()
	facts := func(name string, keys ...string) collect.Facts {
		// Something ordinary, so there is a baseline and later scans report
		// what is new.
		f := collect.Facts{Host: collect.Host{Hostname: name, Kernel: "Linux"},
			Sockets: []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: 25}}}
		for _, k := range keys {
			f.Keys = append(f.Keys, collect.AuthKey{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: k})
		}
		return f
	}
	at := time.Now().Add(-3 * time.Hour)
	process := func(name string, keys ...string) {
		t.Helper()
		at = at.Add(time.Minute)
		// Each host has had a key of its own since the first scan.
		keys = append(keys, "SHA256:own-"+name)
		if _, err := scan.Process(ctx, st, scan.Meta{Target: name, StartedAt: at}, facts(name, keys...), nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"a", "b"} {
		process(n)
		process(n, "SHA256:attacker")
	}
	type reply struct {
		Incidents []struct{ ID string }
		Steps     map[string][]string
		Notes     map[string]string
		Closed    []struct{ Status, Note string }
	}
	get := func() reply {
		t.Helper()
		rec := do(t, h, "GET", "/api/incidents", s.Token(), testAddr, "")
		var r reply
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
			t.Fatalf("incidents = %d %s", rec.Code, rec.Body.String())
		}
		return r
	}
	post := func(path, body string, want int) string {
		t.Helper()
		rec := do(t, h, "POST", path, s.Token(), testAddr, body)
		if rec.Code != want {
			t.Fatalf("%s %s = %d %s", path, body, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	r := get()
	if len(r.Incidents) != 1 {
		t.Fatalf("incidents: %+v", r)
	}
	id := r.Incidents[0].ID
	base := "/api/incidents/" + id

	// What the incident handles is not also offered elsewhere.
	rec := do(t, h, "GET", "/api/alerts", s.Token(), testAddr, "")
	if !strings.Contains(rec.Body.String(), `"incident":"`+id) {
		t.Errorf("alerts do not point at the incident: %s", rec.Body.String())
	}
	rec = do(t, h, "GET", "/api/review", s.Token(), testAddr, "")
	if strings.Contains(rec.Body.String(), "attacker") || !strings.Contains(rec.Body.String(), `"elsewhere":2`) {
		t.Errorf("baseline still offers the incident's items: %s", rec.Body.String())
	}

	post(base+"/done", `{"step":"`+r.Steps[id][0]+`","done":true}`, 200)
	post(base+"/done", `{"step":"nope","done":true}`, 404)
	post(base+"/note", `{"note":"looking"}`, 200)
	if got := get().Notes[id]; got != "looking" {
		t.Errorf("note = %q", got)
	}

	// Not resolved while the key is still there.
	if body := post(base+"/close", `{"status":"resolved","note":""}`, 409); !strings.Contains(body, "still sees") {
		t.Errorf("resolve: %s", body)
	}
	post(base+"/close", `{"status":"open","note":""}`, 400)

	// Removed and scanned again: resolved, with the report kept.
	for _, n := range []string{"a", "b"} {
		process(n)
	}
	r = get()
	if len(r.Incidents) != 1 {
		t.Fatalf("an incident must not vanish by itself: %+v", r)
	}
	post("/api/incidents/"+r.Incidents[0].ID+"/close", `{"status":"resolved","note":"removed the key"}`, 200)
	r = get()
	if len(r.Incidents) != 0 || len(r.Closed) != 1 || r.Closed[0].Status != "resolved" || r.Closed[0].Note != "removed the key" {
		t.Fatalf("after resolving: %+v", r)
	}
	rec = do(t, h, "GET", "/api/closed/1/report", s.Token(), testAddr, "")
	if rec.Code != 200 && !strings.Contains(rec.Body.String(), "Resolved") {
		rec = do(t, h, "GET", "/api/closed/2/report", s.Token(), testAddr, "")
	}
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Resolved") || !strings.Contains(rec.Body.String(), "removed the key") {
		t.Errorf("kept report: %d %s", rec.Code, rec.Body.String())
	}

	// It comes back: a new incident. A false alarm accepts it.
	for _, n := range []string{"a", "b"} {
		process(n, "SHA256:attacker")
	}
	r = get()
	if len(r.Incidents) != 1 {
		t.Fatalf("a returning key raised no incident: %+v", r)
	}
	post("/api/incidents/"+r.Incidents[0].ID+"/close", `{"status":"false_alarm","note":"ours"}`, 200)
	for _, n := range []string{"a", "b"} {
		process(n, "SHA256:attacker")
	}
	if r = get(); len(r.Incidents) != 0 || len(r.Closed) != 2 {
		t.Fatalf("after a false alarm: %+v", r)
	}
}
