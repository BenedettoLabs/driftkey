package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
)

func TestWiden(t *testing.T) {
	type c = fleet.Match
	for _, x := range []struct {
		name string
		in   fleet.Query
		want []c
		why  string
	}{
		{"a folder for a file in it", fleet.Query{Kind: "cron", Match: []c{{Field: "source", Op: "equals", Value: "/etc/cron.d"}}}, []c{{Field: "source", Op: "prefix", Value: "/etc/cron.d"}}, ""},
		{"a guessed place and time", fleet.Query{Kind: "cron", Match: []c{{Field: "source", Op: "equals", Value: "/etc/cron.d"}, {Field: "schedule", Op: "equals", Value: "*/10 * * * *"}, {Field: "command", Op: "equals", Value: "curl"}}},
			[]c{{Field: "command", Op: "contains", Value: "curl"}}, ""},
		{"a program by its name", fleet.Query{Kind: "process_exe", Match: []c{{Field: "Exe", Op: "equals", Value: "xmr"}}}, []c{{Field: "exe", Op: "suffix", Value: "/xmr"}}, ""},
		{"a service without its ending", fleet.Query{Kind: "unit", Match: []c{{Field: "name", Op: "equals", Value: "xmr"}}}, []c{{Field: "name", Op: "prefix", Value: "xmr"}}, ""},
		{"an account stays exact", fleet.Query{Kind: "user", Match: []c{{Field: "name", Op: "equals", Value: "bob"}}}, []c{{Field: "name", Op: "equals", Value: "bob"}}, ""},
		{"a watched file", fleet.Query{Kind: "file", Match: []c{{Field: "path", Op: "equals", Value: "/etc/ld.so.preload"}}}, []c{{Field: "path", Op: "prefix", Value: "/etc/ld.so.preload"}}, ""},
		{"a startup file at home", fleet.Query{Kind: "file", Match: []c{{Field: "path", Op: "prefix", Value: "/home/bob/.bashrc"}}}, []c{{Field: "path", Op: "prefix", Value: "/home/bob/.bashrc"}}, ""},
		{"a field the kind lacks", fleet.Query{Kind: "cron", Match: []c{{Field: "path", Op: "equals", Value: "/etc/cron.d"}}}, []c{{Field: "text", Op: "contains", Value: "/etc/cron.d"}}, ""},
		{"Windows", fleet.Query{Kind: "file", Match: []c{{Field: "path", Op: "equals", Value: `C:\Users\x`}}}, nil, whyWindows},
		{"a Windows program", fleet.Query{Kind: "process_exe", Match: []c{{Field: "exe", Op: "suffix", Value: "vssadmin.exe"}}}, nil, whyWindows},
		{"a description for a name", fleet.Query{Kind: "sshkey", Match: []c{{Field: "user", Op: "equals", Value: "the account they came in with"}}}, []c{{Field: "check_id", Op: "equals", Value: "S3"}}, ""},
		{"a description for a program", fleet.Query{Kind: "process_exe", Match: []c{{Field: "exe", Op: "equals", Value: "the miner"}}}, nil, whyVague},
		{"a connection going out", fleet.Query{Kind: "listener", Match: []c{{Field: "addr", Op: "equals", Value: "8.8.8.8"}}}, nil, whyOutside},
		{"a local address", fleet.Query{Kind: "listener", Match: []c{{Field: "addr", Op: "equals", Value: "10.0.0.1"}}}, []c{{Field: "addr", Op: "equals", Value: "10.0.0.1"}}, ""},
		{"no port", fleet.Query{Kind: "listener", Match: []c{{Field: "port", Op: "equals", Value: "0"}}}, nil, whyVague},
		{"two names at once", fleet.Query{Kind: "user", Match: []c{{Field: "name", Op: "equals", Value: "a"}, {Field: "name", Op: "equals", Value: "b"}}}, nil, whyNever},
		{"two folders at once", fleet.Query{Kind: "file", Match: []c{{Field: "path", Op: "prefix", Value: "/etc/pam.d/"}, {Field: "path", Op: "prefix", Value: "/etc/sudoers"}}}, nil, whyNever},
		{"with Windows, a Windows program", fleet.Query{Kind: "process_exe", Match: []c{{Field: "exe", Op: "equals", Value: "vssadmin"}}}, []c{{Field: "exe", Op: "suffix", Value: `\vssadmin.exe`}}, ""},
		{"with Windows, a Windows path with a space", fleet.Query{Kind: "process_exe", Match: []c{{Field: "exe", Op: "equals", Value: `C:\Program Files\x.exe`}}}, []c{{Field: "exe", Op: "prefix", Value: `C:\Program Files\x.exe`}}, ""},
		{"with Windows, a Run key", fleet.Query{Kind: "file", Match: []c{{Field: "path", Op: "contains", Value: `HKLM\Software\Run`}}}, []c{{Field: "path", Op: "contains", Value: `Software\Run`}}, ""},
	} {
		q := x.in
		why := widen(&q, strings.HasPrefix(x.name, "with Windows"))
		if why != x.why {
			t.Errorf("%s: %q", x.name, why)
			continue
		}
		if why != "" {
			continue
		}
		if len(q.Match) != len(x.want) {
			t.Errorf("%s: %+v", x.name, q.Match)
			continue
		}
		for i := range q.Match {
			if q.Match[i] != x.want[i] {
				t.Errorf("%s: %+v", x.name, q.Match[i])
			}
		}
	}
}

// What is marked as normal, and words that miss in Driftkey's own alerts, say
// little either way.
func TestHuntSaysLittle(t *testing.T) {
	st := caseStore(t)
	ctx := context.Background()
	inc, _, err := Incidents(ctx, st)
	if err != nil || len(inc) == 0 {
		t.Fatal(err)
	}
	if _, err := AcceptLatest(ctx, st, "db-1"); err != nil {
		t.Fatal(err)
	}
	look := func(kind, field, op, value string) agent.Behaviour {
		return agent.Behaviour{What: value, Query: &fleet.Query{Kind: kind, Match: []fleet.Match{{Field: field, Op: op, Value: value}}}}
	}
	h, err := RunHunt(ctx, st, nil, HuntRequest{Report: "x y", By: "x", Behaviours: []agent.Behaviour{
		look("alert", "text", "contains", "password guess"), look("alert", "check_id", "equals", "L1"), look("alert", "check_id", "equals", "P2"),
		{What: "backup on db-1", Query: &fleet.Query{Kind: "cron", Match: []fleet.Match{{Field: "command", Op: "contains", Value: "backup.sh"}, {Field: "host", Op: "equals", Value: "db-1"}}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{HuntUnclear, HuntNotSeen, HuntSeen, HuntUnclear} {
		if h.Behaviours[i].Status != want {
			t.Errorf("%d: %+v", i, h.Behaviours[i])
		}
	}
	// What the report names stays "seen", though it was there from the start.
	h, err = RunHunt(ctx, st, nil, HuntRequest{Report: "It runs a job called `backup.sh`.", By: "x", Behaviours: []agent.Behaviour{look("cron", "command", "contains", "backup.sh")}})
	if err != nil || h.Behaviours[0].Status != HuntSeen {
		t.Errorf("%v %+v", err, h.Behaviours)
	}
}

func TestElsewhere(t *testing.T) {
	for value, want := range map[string]bool{"/usr/share/.cache/x": true, "shell.php": true, "/etc/ld.so.preload": false, "/etc/pam.d/sshd": false, "sudoers": false, ".bashrc": false, "/home/bob/.bashrc": false, "/etc/sudoers.d/x": false,
		`HKLM\Software\Run`: false, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\x.bat`: false, `C:\Users\Public\x.exe`: true} {
		q := fleet.Query{Kind: "file", Match: []fleet.Match{{Field: "path", Op: "contains", Value: value}}}
		if elsewhere(q) != want {
			t.Errorf("%s: %v", value, !want)
		}
	}
	h, err := RunHunt(context.Background(), caseStore(t), nil, HuntRequest{Report: "x y", By: "x", Behaviours: []agent.Behaviour{
		{What: "Writes a web shell", Query: &fleet.Query{Kind: "file", Match: []fleet.Match{{Field: "path", Op: "contains", Value: "shell.php"}}}}}})
	if err != nil || h.Behaviours[0].Status != HuntCannot || h.Behaviours[0].Reason != whyFile {
		t.Errorf("%v %+v", err, h.Behaviours)
	}
}
