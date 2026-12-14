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

func TestAlertGroups(t *testing.T) {
	s, h, st := storeServer(t)
	host := func(name string, pid int, cmdline string) {
		facts := collect.Facts{
			Host:      collect.Host{Hostname: name, Kernel: "Linux"},
			Processes: []collect.Process{{PID: pid, Exe: "/tmp/.x", Comm: ".x", Cmdline: cmdline}},
		}
		if _, err := scan.Process(context.Background(), st, scan.Meta{Target: name, StartedAt: time.Now(), ReviewAll: true}, facts, nil); err != nil {
			t.Fatal(err)
		}
	}
	get := func() map[string]alert {
		rec := do(t, h, "GET", "/api/alerts", s.Token(), testAddr, "")
		var body struct {
			Alerts  []alert
			Scanned int `json:"scanned_hosts"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("alerts = %d %s", rec.Code, rec.Body.String())
		}
		m := map[string]alert{}
		for _, a := range body.Alerts {
			m[a.Target] = a
		}
		return m
	}
	host("a", 10, ".x -q")
	host("b", 999, ".x -q")
	host("c", 10, ".x --other")
	as := get()
	if as["a"].Group == "" || as["a"].Group != as["b"].Group {
		t.Fatalf("same alert on two hosts is not one group: %+v", as)
	}
	if as["a"].Group == as["c"].Group {
		t.Fatal("a different command line must not be grouped")
	}

	decide := func(body string) string {
		rec := do(t, h, "POST", "/api/alerts/decisions", s.Token(), testAddr, body)
		return strings.TrimSpace(rec.Body.String())
	}
	// c does not report this alert and nope does not exist: both skipped.
	got := decide(`{"group":"` + as["a"].Group + `","status":"accepted","targets":["a","c","nope"]}`)
	if got != `{"skipped":["c","nope"],"updated":["a"]}` {
		t.Fatalf("decide = %s", got)
	}
	left := get()
	if _, ok := left["a"]; ok || len(left) != 2 {
		t.Fatalf("only a should be gone (b was not named): %+v", left)
	}
	for _, bad := range []string{`{}`, `{"group":"x","status":"pending","targets":["a"]}`, `{"group":"x","status":"accepted","targets":[]}`, `[]`} {
		if rec := do(t, h, "POST", "/api/alerts/decisions", s.Token(), testAddr, bad); rec.Code != 400 {
			t.Errorf("%s: status %d", bad, rec.Code)
		}
	}
	if rec := do(t, h, "POST", "/api/alerts/decisions", "wrong", testAddr, `{}`); rec.Code != 401 {
		t.Errorf("no token: %d", rec.Code)
	}
}
