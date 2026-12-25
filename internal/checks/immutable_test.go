package checks

import (
	"fmt"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestLockedFiles(t *testing.T) {
	file := func(p, mode string) collect.ImmutableFile {
		return collect.ImmutableFile{Path: p, Owner: "root", Mode: mode}
	}
	for _, c := range []struct {
		name string
		f    collect.Facts
		want Severity
	}{
		{"hardened accounts", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/passwd", "644"), file("/etc/shadow", "640")}}, Low},
		{"accounts with a second root", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/shadow", "640")},
			Users: []collect.User{{Name: "root"}, {Name: "toor"}}}, High},
		{"hardened sshd", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/ssh/sshd_config", "600")}}, Low},
		{"cron", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/cron.d/backup", "644")},
			Cron: []collect.CronEntry{{Source: "/etc/cron.d/backup", Command: "/usr/local/bin/backup"}}}, Medium},
		{"cron that runs from /tmp", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/cron.d/x", "644")},
			Cron: []collect.CronEntry{{Source: "/etc/cron.d/x", Command: "sh /var/tmp/.x"}}}, High},
		{"another job's command", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/cron.d/backup", "644")},
			Cron: []collect.CronEntry{{Source: "/etc/cron.d/x", Command: "sh /var/tmp/.x"}}}, Medium},
		{"service", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/systemd/system/x.service", "644")},
			Units: []collect.Unit{{Path: "/etc/systemd/system/x.service", Commands: []string{"ExecStart=/dev/shm/x"}}}}, High},
		{"stock hidden file", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/cron.d/.placeholder", "644")}}, Medium},
		{"hidden job", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/cron.d/.x", "644")}}, High},
		{"keys", collect.Facts{Immutable: []collect.ImmutableFile{file("/root/.ssh/authorized_keys", "600")}}, Medium},
		{"empty preload list", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/ld.so.preload", "644")}}, Medium},
		{"preload list", collect.Facts{Immutable: []collect.ImmutableFile{file("/etc/ld.so.preload", "644")},
			Files: []collect.WatchedFile{{Path: "/etc/ld.so.preload", Lines: []string{"/usr/lib/x.so"}}}}, High},
		{"temp file", collect.Facts{Immutable: []collect.ImmutableFile{file("/tmp/note", "644")}}, Medium},
		{"temp program", collect.Facts{Immutable: []collect.ImmutableFile{file("/tmp/note", "644"), file("/tmp/x", "755")}}, High},
		{"replaced login module", collect.Facts{Immutable: []collect.ImmutableFile{file("/usr/lib64/security/pam_unix.so", "755")},
			Changed: []collect.ChangedProgram{{Path: "/usr/lib64/security/pam_unix.so"}}}, High},
	} {
		got := runCheck(t, "S10", c.f)
		if len(got) != 1 || got[0].Severity != c.want || got[0].Technique != "T1222.002" {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
}

func TestLockedFilesAreGrouped(t *testing.T) {
	var f collect.Facts
	for i := range 150 {
		f.Immutable = append(f.Immutable, collect.ImmutableFile{Path: fmt.Sprintf("/etc/cron.d/job%d", i), Mode: "644"})
	}
	f.Immutable = append(f.Immutable, collect.ImmutableFile{Path: "/etc/cron.d/zz", AppendOnly: true}, collect.ImmutableFile{Path: "/etc/passwd"})
	f.Cron = []collect.CronEntry{{Source: "/etc/cron.d/zz", Command: "/tmp/x"}}
	got := runCheck(t, "S10", f)
	// The one that stands out leads, however many there are.
	if len(got) != 2 || got[0].Key[:12] != "S10:accounts" || got[1].Severity != High || got[1].Evidence["path"] != "/etc/cron.d/zz" ||
		got[1].Title != "Locked so that it can only grow: /etc/cron.d/zz (and 150 more)" || strings.Count(got[1].Evidence["paths"], ",") != maxListed-1 {
		t.Errorf("%+v", got)
	}
	// The order of the list does not matter, another file does.
	f.Immutable[0], f.Immutable[9] = f.Immutable[9], f.Immutable[0]
	if again := runCheck(t, "S10", f); again[1].Key != got[1].Key {
		t.Error("the key depends on the order")
	}
	f.Immutable[0].Path = "/etc/cron.d/new"
	if again := runCheck(t, "S10", f); again[1].Key == got[1].Key {
		t.Error("another locked file has the same key")
	}
}
