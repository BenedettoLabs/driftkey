package checks

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestLoggingOff(t *testing.T) {
	unit := func(name, load, active, enabled string) collect.Track {
		return collect.Track{Kind: "unit", Unit: name + ".service", Load: load, Active: active, Enabled: enabled}
	}
	for _, c := range []struct {
		tr   collect.Track
		want Severity // empty means nothing
	}{
		{collect.Track{Kind: "history", User: "root", Path: "/root/.bash_history", Target: "/dev/null"}, Medium},
		{collect.Track{Kind: "log", Path: "/var/log/wtmp", Target: "/dev/null"}, High},
		{unit("systemd-journald", "loaded", "active", "static"), ""},
		{unit("systemd-journald", "loaded", "inactive", "static"), High},
		{unit("systemd-journald", "masked", "inactive", "masked"), High},
		{unit("auditd", "loaded", "inactive", "enabled"), Medium},
		{unit("auditd", "loaded", "failed", "enabled"), Medium},
		{unit("auditd", "loaded", "activating", "enabled"), ""},
		{unit("auditd", "loaded", "inactive", "disabled"), ""}, // installed, never used
		{collect.Track{Kind: "unit", Unit: "auditd.service", Load: "loaded", Active: "inactive", Enabled: "disabled", Ran: true}, Medium},
		{collect.Track{Kind: "unit", Unit: "auditd.service", Load: "loaded", Active: "active", Enabled: "disabled", Ran: true}, ""},
		{unit("rsyslog", "masked", "inactive", "masked"), Medium},
		{unit("rsyslog", "loaded", "active", "enabled"), ""},
		{collect.Track{Kind: "other"}, ""},
	} {
		got := loggingOff{}.Run(collect.Facts{Tracks: []collect.Track{c.tr}})
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0].Severity != c.want || got[0].Technique == "" || got[0].Key == "") {
			t.Errorf("%+v: %+v, want %q", c.tr, got, c.want)
		}
	}
}
