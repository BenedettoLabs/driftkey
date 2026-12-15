package fleet_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func fleetStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "dk.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	base := collect.Facts{
		Host:  collect.Host{Kernel: "Linux"},
		Users: []collect.User{{Name: "root", UID: 0, Shell: "/bin/bash"}},
		Sockets: []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 22,
			Procs: []collect.SocketProc{{Name: "sshd", PID: 1}}}},
		Processes: []collect.Process{{PID: 1, Exe: "/usr/sbin/sshd", Comm: "sshd"}},
	}
	for _, name := range []string{"web-1", "web-2", "db-1"} {
		f := base
		f.Host.Hostname = name
		if _, err := scan.Process(ctx, st, scan.Meta{Target: name, StartedAt: time.Now().Add(-30 * 24 * time.Hour)}, f, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Later, web-2 gets a backdoor port and a new account.
	f := base
	f.Host.Hostname = "web-2"
	f.Users = append(f.Users, collect.User{Name: "backdoor", UID: 1001, Shell: "/bin/bash"})
	f.Sockets = append(f.Sockets, collect.Socket{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 4444,
		Procs: []collect.SocketProc{{Name: ".x", PID: 9}}})
	f.Processes = append(f.Processes, collect.Process{PID: 9, Exe: "/tmp/.x", Comm: ".x"})
	if _, err := scan.Process(ctx, st, scan.Meta{Target: "web-2", StartedAt: time.Now()}, f, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.AddToGroup(ctx, "web", "web-1"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddToGroup(ctx, "web", "web-2"); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestRun(t *testing.T) {
	st := fleetStore(t)
	run := func(q fleet.Query) *fleet.Result {
		t.Helper()
		r, err := fleet.Run(context.Background(), st, q, time.Now())
		if err != nil {
			t.Fatalf("%+v: %v", q, err)
		}
		return r
	}
	hosts := func(r *fleet.Result) string { return strings.Join(r.Hosts, ",") }

	if r := run(fleet.Query{Kind: "listener", Match: []fleet.Match{{Field: "port", Op: "equals", Value: "4444"}}}); hosts(r) != "web-2" || r.Total != 1 || r.Searched != 3 {
		t.Errorf("port 4444: %+v", r)
	}
	if r := run(fleet.Query{Kind: "listener", Match: []fleet.Match{{Field: "port", Op: "equals", Value: "4444"}}, Without: true}); hosts(r) != "db-1,web-1" || len(r.Rows) != 0 {
		t.Errorf("without 4444: %+v", r)
	}
	if r := run(fleet.Query{Kind: "user", Match: []fleet.Match{{Field: "uid", Op: "gt", Value: "999"}}, SinceDays: 7}); hosts(r) != "web-2" || r.Rows[0].Text == "" {
		t.Errorf("new accounts: %+v", r)
	}
	if r := run(fleet.Query{Kind: "user", SinceDays: 60}); hosts(r) != "web-2" || r.Total != 1 {
		t.Errorf("first-scan items counted as new: %+v", r)
	}
	if r := run(fleet.Query{Kind: "user", SinceDays: 7, Group: "web", Status: []string{"accepted"}}); r.Total != 0 || r.Searched != 2 {
		t.Errorf("accepted new users in web: %+v", r)
	}
	if r := run(fleet.Query{Kind: "", Match: []fleet.Match{{Field: "text", Op: "contains", Value: "SSHD"}}}); hosts(r) != "db-1,web-1,web-2" {
		t.Errorf("anything sshd: %+v", r)
	}
	if r := run(fleet.Query{Kind: "alert", MinSeverity: "high"}); hosts(r) != "web-2" {
		t.Errorf("alerts: %+v", r)
	}
	if r := run(fleet.Query{Kind: "alert", Match: []fleet.Match{{Field: "evidence", Op: "contains", Value: "/tmp/.x"}}}); hosts(r) != "web-2" {
		t.Errorf("alert evidence: %+v", r)
	}
	if r := run(fleet.Query{Kind: "host", Match: []fleet.Match{{Field: "group", Op: "equals", Value: "web"}, {Field: "target", Op: "suffix", Value: "-1"}}}); hosts(r) != "web-1" {
		t.Errorf("hosts: %+v", r)
	}
	if r := run(fleet.Query{Kind: "listener", Match: []fleet.Match{{Field: "port", Op: "equals", Value: "22", Not: true}}, Hosts: []string{"web-2"}}); r.Total != 1 {
		t.Errorf("not 22: %+v", r)
	}

	if r := run(fleet.Query{Kind: "alert", Match: []fleet.Match{{Field: "target", Op: "equals", Value: "web-2"}}}); hosts(r) != "web-2" || r.Total == 0 {
		t.Errorf("alerts by host: %+v", r)
	}
	if r := run(fleet.Query{Kind: "user", Match: []fleet.Match{{Field: "host", Op: "prefix", Value: "web"}, {Field: "name", Op: "equals", Value: "root"}}}); hosts(r) != "web-1,web-2" {
		t.Errorf("users by host: %+v", r)
	}
	for _, bad := range []fleet.Query{
		{Kind: "passwords"}, {Kind: "user", Match: []fleet.Match{{Field: "password", Op: "equals", Value: "x"}}},
		{Kind: "user", Match: []fleet.Match{{Field: "uid", Op: "lt", Value: "abc"}}}, {Kind: "user", Match: []fleet.Match{{Field: "uid", Op: "regex", Value: "."}}},
		{Kind: "user", Match: []fleet.Match{{Field: "name", Op: "equals", Value: ""}}}, {Kind: "user", Group: "nope"}, {Kind: "user", Hosts: []string{"x"}},
		{Kind: "user", Status: []string{"deleted"}}, {Kind: "alert", MinSeverity: "awful"}, {Kind: "host", Without: true}, {Kind: "user", SinceDays: -1},
	} {
		if _, err := fleet.Run(context.Background(), st, bad, time.Now()); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestDescribe(t *testing.T) {
	q := fleet.Query{Kind: "listener", Match: []fleet.Match{{Field: "port", Op: "equals", Value: "4444"}}, SinceDays: 7, Group: "web"}
	if got := q.Describe(); got != `Listening ports where port is "4444", new in the last 7 days, in group "web"` {
		t.Errorf("%s", got)
	}
	q = fleet.Query{Kind: "unit", Match: []fleet.Match{{Field: "name", Op: "prefix", Value: "auditd"}}, Without: true}
	if got := q.Describe(); got != `Hosts without systemd services and timers where name starts with "auditd", on every scanned host` {
		t.Errorf("%s", got)
	}
}
