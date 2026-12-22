package checks

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestP9HiddenProcess(t *testing.T) {
	mount := func(pid int, point, root, fs string) collect.HiddenProc {
		return collect.HiddenProc{PID: pid, Kind: "mount", MountPoint: point, Root: root, FSType: fs, Source: "src"}
	}
	f := collect.Facts{
		Users: []collect.User{{Name: "bob", UID: 1000}},
		HiddenProcs: []collect.HiddenProc{
			mount(10, "/proc/10", "/empty", "ext4"),
			mount(11, "/proc/11", "/empty", "ext4"),
			{PID: 200, Kind: "unlisted", UID: 1000, Name: "x", Cgroup: "/sys/fs/cgroup/user-1000.slice/session-4.scope/cgroup.procs"},
		},
	}
	got := runCheck(t, "P9", f)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	m, u := got[0], got[1]
	if m.Severity != Critical || m.Technique != "T1564.013" || m.Evidence["pids"] != "10, 11" || m.Key != "P9:mount:ext4:src:/empty:" {
		t.Errorf("mount = %+v", m)
	}
	if u.Severity != Critical || u.Technique != "T1564" || u.Evidence["user"] != "bob" ||
		u.Key != "P9:unlisted:x:/user-#.slice/session-#.scope" {
		t.Errorf("unlisted = %+v", u)
	}

	// Keys stay the same when the process numbers change.
	a := runCheck(t, "P9", collect.Facts{HiddenProcs: []collect.HiddenProc{mount(10, "/proc/10", "/10", "proc")}})
	b := runCheck(t, "P9", collect.Facts{HiddenProcs: []collect.HiddenProc{mount(99, "/proc/99", "/99", "proc")}})
	if a[0].Key != b[0].Key || strings.Contains(a[0].Key, "10") {
		t.Errorf("keys %q %q", a[0].Key, b[0].Key)
	}
}

func TestP9NothingHidden(t *testing.T) {
	for name, f := range map[string]collect.Facts{
		"no facts":     {},
		"processes":    facts(proc(10, 1, "sshd", "/usr/sbin/sshd", "sshd")),
		"unknown kind": {HiddenProcs: []collect.HiddenProc{{PID: 5, Kind: "other"}}},
	} {
		if got := runCheck(t, "P9", f); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
