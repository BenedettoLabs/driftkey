package ui

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func TestInvestigationAPI(t *testing.T) {
	s, h, st := storeServer(t)
	// No AI: the rules propose checks.
	s.opts.Provider = func(config.AI) (ai.Provider, error) { return nil, ai.ErrNotConfigured }
	var ran []string
	s.opts.FollowUp = func(_ context.Context, host string, cmds []transport.Command) ([]transport.Result, []error) {
		res := make([]transport.Result, len(cmds))
		for i, c := range cmds {
			ran = append(ran, host+" "+c.ID())
			res[i].Stdout = []byte("ok")
		}
		return res, make([]error, len(cmds))
	}
	facts := collect.Facts{Host: collect.Host{Hostname: "web", Kernel: "Linux"}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web", StartedAt: time.Now().Add(-time.Hour)}, facts, nil); err != nil {
		t.Fatal(err)
	}
	facts.Users = []collect.User{{Name: "backdoor", UID: 1001, Shell: "/bin/bash", Home: "/home/backdoor"}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web", StartedAt: time.Now()}, facts, nil); err != nil {
		t.Fatal(err)
	}

	type reply struct {
		Investigation *scan.Investigation
		Working       bool
	}
	call := func(method, path, body string, code int) reply {
		t.Helper()
		rec := do(t, h, method, path, s.Token(), testAddr, body)
		var r reply
		if rec.Code != code || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
			t.Fatalf("%s %s = %d %s", method, path, rec.Code, rec.Body.String())
		}
		return r
	}
	call("POST", "/api/investigations", `{"host":"nope"}`, 400)
	call("POST", "/api/investigations", `{}`, 400)
	r := call("POST", "/api/investigations", `{"host":"web"}`, 200)
	id := r.Investigation.ID
	s.background.Wait()
	r = call("GET", "/api/investigations?scope=host:web", "", 200)
	inv := r.Investigation
	if inv == nil || inv.ID != id || inv.Status != scan.InvProposed || inv.Rounds[0].ProposedBy != "rules" || len(inv.Rounds[0].Proposed) != 2 {
		t.Fatalf("proposed %+v", inv)
	}
	if len(ran) != 0 {
		t.Fatal("ran before approval")
	}
	call("POST", "/api/investigations/"+id+"/run", `{"approve":[]}`, 400)
	call("POST", "/api/investigations/"+id+"/run", `{"approve":[1]}`, 200)
	s.background.Wait()
	inv = call("GET", "/api/investigations?id="+id, "", 200).Investigation
	if inv.Status != scan.InvDone || len(inv.Rounds[0].Results) != 1 || strings.Join(ran, ",") != "web followup-user_logins" {
		t.Fatalf("after run %+v %v", inv, ran)
	}
	call("POST", "/api/investigations/"+id+"/run", `{"approve":[0]}`, 409)
}
