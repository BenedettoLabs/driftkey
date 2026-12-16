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

func TestFleetReview(t *testing.T) {
	s, h, st := storeServer(t)
	host := func(name, key string) {
		facts := collect.Facts{
			Host:  collect.Host{Hostname: name, Kernel: "Linux"},
			Users: []collect.User{{Name: "root", UID: 0, Shell: "/bin/bash"}},
			Keys:  []collect.AuthKey{{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: key}},
		}
		if _, err := scan.Process(context.Background(), st, scan.Meta{Target: name, StartedAt: time.Now(), ReviewAll: true}, facts, nil); err != nil {
			t.Fatal(err)
		}
	}
	host("a", "SHA256:same")
	host("b", "SHA256:same")
	host("c", "SHA256:other")

	type reply struct {
		Groups []reviewGroup
		Items  int
		Hosts  int
	}
	get := func() reply {
		rec := do(t, h, "GET", "/api/review", s.Token(), testAddr, "")
		var r reply
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
			t.Fatalf("review = %d %s", rec.Code, rec.Body.String())
		}
		return r
	}
	r := get()
	if r.Hosts != 3 || len(r.Groups) == 0 {
		t.Fatalf("reply %+v", r)
	}
	var shared, odd *reviewGroup
	for i, g := range r.Groups {
		if g.Kind == "sshkey" && len(g.Targets) == 2 {
			shared = &r.Groups[i]
		}
		if g.Kind == "sshkey" && len(g.Targets) == 1 {
			odd = &r.Groups[i]
		}
	}
	if shared == nil || odd == nil || odd.Targets[0] != "c" {
		t.Fatalf("the same key on a and b must be one group and c's its own: %+v", r.Groups)
	}

	one := do(t, h, "GET", "/api/hosts/a/baseline?status=review", s.Token(), testAddr, "")
	if one.Code != 200 || !strings.Contains(one.Body.String(), `"other_hosts":1`) {
		t.Errorf("a's key is also on b: %d %s", one.Code, one.Body.String())
	}

	rec := do(t, h, "POST", "/api/review/decisions", s.Token(), testAddr,
		`{"group":"`+shared.ID+`","status":"accepted","targets":["a","b","c","nope"]}`)
	if got := strings.TrimSpace(rec.Body.String()); got != `{"skipped":["c","nope"],"updated":["a","b"]}` {
		t.Fatalf("decide = %s", got)
	}
	for _, g := range get().Groups {
		if g.ID == shared.ID {
			t.Fatal("decided group still listed")
		}
	}
	for _, bad := range []string{`{}`, `{"group":"x","status":"pending","targets":["a"]}`, `{"group":"x","status":"accepted","targets":[]}`} {
		if rec := do(t, h, "POST", "/api/review/decisions", s.Token(), testAddr, bad); rec.Code != 400 {
			t.Errorf("%s: status %d", bad, rec.Code)
		}
	}
}
