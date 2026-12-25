package checks

import (
	"strconv"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestStrayProgram(t *testing.T) {
	for _, c := range []struct {
		p    collect.StrayProgram
		want Severity
	}{
		{collect.StrayProgram{Path: "/usr/bin/docker-compose"}, Medium},
		{collect.StrayProgram{Path: "/usr/bin/node", Real: "/opt/node/bin/node"}, Medium},
		{collect.StrayProgram{Path: "/usr/bin/python", Real: "/opt/x", Taken: true}, High},
		{collect.StrayProgram{Path: "/usr/bin/awk", Real: "/opt/x", Taken: true}, Critical},
		{collect.StrayProgram{Path: "/usr/lib64/security/pam_evil.so"}, High},
		{collect.StrayProgram{Path: "/usr/bin/.x"}, High},
		{collect.StrayProgram{Path: "/usr/bin/x", Real: "/tmp/x"}, High},
		{collect.StrayProgram{Path: "/usr/bin/x", Real: "/home/bob/.cache/x"}, High},
		{collect.StrayProgram{Path: "/usr/bin/sshd"}, High},
		{collect.StrayProgram{Path: "/usr/bin/python3", Taken: true}, High},
		{collect.StrayProgram{Path: "/usr/bin/tools", Kind: "folder"}, Medium},
		{collect.StrayProgram{Path: "/usr/bin/.cache", Kind: "folder"}, High},
		{collect.StrayProgram{Path: "/usr/bin/pipe", Kind: "odd"}, High},
	} {
		got := strayProgram{}.Run(collect.Facts{Stray: []collect.StrayProgram{c.p}})
		if len(got) != 1 || got[0].Severity != c.want {
			t.Errorf("%+v: %+v, want %s", c.p, got, c.want)
		}
	}
	if got := (strayProgram{}).Run(collect.Facts{}); len(got) != 0 {
		t.Errorf("nothing: %+v", got)
	}
}

func TestStrayProgramMany(t *testing.T) {
	f := collect.Facts{Stray: []collect.StrayProgram{{Path: "/usr/lib/security/pam_evil.so"}}}
	for i := range 11 {
		f.Stray = append(f.Stray, collect.StrayProgram{Path: "/usr/bin/a" + strconv.Itoa(i)})
	}
	got := strayProgram{}.Run(f)
	if len(got) != 2 || got[0].Severity != High || got[1].Severity != Medium || got[1].Evidence["count"] != "11" {
		t.Fatalf("got %+v", got)
	}
	f.Stray[3].SHA256 = "other"
	if again := (strayProgram{}).Run(f); again[1].Key == got[1].Key {
		t.Error("a changed file keeps the key")
	}
}
