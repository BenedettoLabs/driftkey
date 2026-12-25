package checks

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestInjectedCode(t *testing.T) {
	for _, c := range []struct {
		name, exe, flags string
		want             Severity // empty means nothing
	}{
		{"sshd", "/usr/sbin/sshd", "rx", High},
		{"a systemd service", "/usr/lib/systemd/systemd-logind", "rwx", High},
		{"cron with a code library", "/usr/sbin/cron", "rwx,engine", High},
		{"updated sshd", "/usr/sbin/sshd (deleted)", "rx", High},
		{"unknown program", "/opt/app/server", "rwx", Medium},
		{"grep with PCRE", "/usr/bin/grep", "rwx,engine", ""},
		{"luajit built in", "/usr/bin/luajit", "rx", ""},
		{"sbcl", "/usr/bin/sbcl", "rwx", ""},
		{"python", "/usr/bin/python3.11", "rwx", ""},
		{"hollowed", "/opt/app/server", "rwx,hollow", High},
		{"hollowed sshd with a library", "/usr/sbin/sshd", "rx,hollow,engine", High},
		{"node in large pages", "/usr/bin/node", "rx,hollow,engine", Medium},
		{"no program file known", "", "rx", ""},
	} {
		f := collect.Facts{Processes: []collect.Process{{PID: 7, Comm: "x", Exe: c.exe}},
			ProcMem: []collect.ProcAnomaly{{PID: 7, Kind: "code", Flags: c.flags, Value: "64"}, {PID: 8, Kind: "code", Flags: "rwx", Value: "64"}}}
		got := runCheck(t, "P11", f)
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0].Severity != c.want || got[0].Key == "") {
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		}
	}
}

func TestInjectedCodeGroupsProcesses(t *testing.T) {
	var f collect.Facts
	for pid := 1; pid <= 50; pid++ {
		f.Processes = append(f.Processes, collect.Process{PID: pid, Comm: "server", Exe: "/opt/app/server"})
		f.ProcMem = append(f.ProcMem, collect.ProcAnomaly{PID: pid, Kind: "code", Flags: "rwx", Value: "64"})
	}
	if got := runCheck(t, "P11", f); len(got) != 1 || got[0].Evidence["processes"] != "50" || got[0].Key != "P11:/opt/app/server" {
		t.Errorf("%+v", got)
	}
}
