package ui

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/incident"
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
	// Two people close it at once: one record, and the other is told.
	codes := make(chan int, 2)
	path := "/api/incidents/" + r.Incidents[0].ID + "/close"
	for range 2 {
		go func() {
			codes <- do(t, h, "POST", path, s.Token(), testAddr, `{"status":"false_alarm","note":"ours"}`).Code
		}()
	}
	if a, b := <-codes, <-codes; min(a, b) != 200 || max(a, b) != 404 {
		t.Fatalf("closing twice at once = %d and %d", a, b)
	}
	for _, n := range []string{"a", "b"} {
		process(n, "SHA256:attacker")
	}
	if r = get(); len(r.Incidents) != 0 || len(r.Closed) != 2 {
		t.Fatalf("after a false alarm: %+v", r)
	}
}

// Cleaning a host up and scanning again must not take anything out of an
// open incident, even what was never held.
func TestCleanUpThenResolve(t *testing.T) {
	s, h, st := storeServer(t)
	ctx := context.Background()
	at := time.Now().Add(-time.Hour)
	process := func(infected bool) {
		t.Helper()
		at = at.Add(time.Minute)
		for _, n := range []string{"a", "b"} {
			f := collect.Facts{Host: collect.Host{Hostname: n, Kernel: "Linux"},
				Sockets: []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: 25}}}
			if infected {
				f.Sockets = append(f.Sockets, collect.Socket{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 4444,
					Procs: []collect.SocketProc{{Name: ".x", PID: 9}}})
				f.Processes = []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x", Cmdline: "/tmp/.x"}}
			}
			if _, err := scan.Process(ctx, st, scan.Meta{Target: n, StartedAt: at}, f, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	process(false)
	process(true)
	only := func() incident.Incident {
		t.Helper()
		incs, _, err := scan.Incidents(ctx, st)
		if err != nil || len(incs) != 1 {
			t.Fatalf("incidents: %v %+v", err, incs)
		}
		return incs[0]
	}
	before := only()
	for _, e := range before.Events {
		if e.Gone {
			t.Errorf("gone while still there: %+v", e)
		}
	}
	// A story saved now must still be there after the clean-up.
	if err := st.SaveIncidentStory(ctx, before.ID, json.RawMessage(`{"incident_id":"`+before.ID+`","summary":"x"}`)); err != nil {
		t.Fatal(err)
	}
	// Twice, to be sure it lasts.
	process(false)
	process(false)
	after := only()
	if after.ID != before.ID || len(after.Events) != len(before.Events) {
		t.Fatalf("the incident changed: %d events %s, then %d %s", len(before.Events), before.ID, len(after.Events), after.ID)
	}
	for i, e := range after.Events {
		if e.Title != before.Events[i].Title || e.Target != before.Events[i].Target {
			t.Errorf("event %d moved: %q then %q", i, before.Events[i].Title, e.Title)
		}
		if !e.Gone {
			t.Errorf("not marked gone: %+v", e)
		}
	}
	rec := do(t, h, "POST", "/api/incidents/"+after.ID+"/close", s.Token(), testAddr, `{"status":"resolved","note":"cleaned"}`)
	if rec.Code != 200 {
		t.Fatalf("resolve = %d %s", rec.Code, rec.Body.String())
	}
	if incs, _, _ := scan.Incidents(ctx, st); len(incs) != 0 {
		t.Fatalf("still open: %+v", incs)
	}
	if story, err := scan.LoadStory(ctx, st, after.ID); err != nil || story != nil {
		t.Errorf("story left on a closed incident: %v %+v", err, story)
	}
	if kept, err := st.Remembered(ctx); err != nil || len(kept) != 0 {
		t.Errorf("still remembered: %v %+v", err, kept)
	}
	process(false)
	if incs, _, _ := scan.Incidents(ctx, st); len(incs) != 0 {
		t.Fatalf("came back by itself: %+v", incs)
	}
}
