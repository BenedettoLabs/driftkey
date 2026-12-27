package scan

import (
	"slices"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/incident"
)

func winCase() (incident.Incident, map[string]bool) {
	ev := func(source, kind string, e map[string]string) incident.Event {
		return incident.Event{Signal: incident.Signal{Target: "w", Source: source, Kind: kind, Key: kind, Title: kind, Severity: "high", Evidence: e}}
	}
	return incident.Incident{ID: "a", Title: "case", Hosts: []string{"w"}, Events: []incident.Event{
		ev("finding", "W1", map[string]string{"pid": "4242", "parent_pid": "4", "exe": `C:\Users\Public\a b.exe`, "user": `HOST\eve`}),
		ev("finding", "W6", map[string]string{"task": `\x`, "command": `"C:\Program Files\q\r.exe" /s C:\Temp\s.ps1`}),
		ev("change", "unit", map[string]string{"os": "windows", "name": "svc"}),
		ev("change", "cron", map[string]string{"os": "windows", "source": `\y`}),
	}}, map[string]bool{"w": true}
}

func TestWindowsAllowedArgs(t *testing.T) {
	inc, win := winCase()
	a := allowedArgs(inc, win)["w"]
	for kind, want := range map[string][]string{
		"path": {`C:\Users\Public\a b.exe`, `C:\Program Files\q\r.exe`, `C:\Temp\s.ps1`}, "dir": {`C:\Users\Public`, `C:\Program Files\q`, `C:\Temp`},
		"pid": {"4242"}, "user": {`HOST\eve`}, "unit": {"svc"}, "task": {`\x`, `\y`},
	} {
		if !slices.Equal(a[kind], want) {
			t.Errorf("%s: %q", kind, a[kind])
		}
	}
}

func TestWindowsRulesAndLearning(t *testing.T) {
	inc, win := winCase()
	inv := &Investigation{Incident: inc, Windows: win, Allowed: allowedArgs(inc, win), Status: InvProposing}
	checks, dropped := inv.accept(ruleProposals(inc, inv.Allowed, win))
	got := map[string]bool{}
	for _, c := range checks {
		got[c.Check] = true
	}
	for _, want := range []string{"process_detail", "file_info", "task_info", "unit_status"} {
		if !got[want] {
			t.Errorf("%s is not proposed: %+v", want, checks)
		}
	}
	if dropped != 0 {
		t.Errorf("%d proposals were refused", dropped)
	}
	inv.learn([]FollowResult{
		{FollowCheck: FollowCheck{Host: "w", Check: "process_detail"}, Output: "parent: 77 | cmd.exe | C:\\Windows\\System32\\cmd.exe\nparent: 4 | System\nparent: ended\n"},
		{FollowCheck: FollowCheck{Host: "w", Check: "dir_list", Arg: `C:\Temp`}, Output: "file: k e.txt | 12 | 2026\nfolder: sub | 2026\nfile: a\\..\\b | 1"},
		{FollowCheck: FollowCheck{Host: "w", Check: "file_head"}, Output: "parent: 99 | x | C:\\evil.exe"},
	})
	a := inv.Allowed["w"]
	if !slices.Contains(a["pid"], "77") || !slices.Contains(a["path"], `C:\Temp\k e.txt`) || !slices.Contains(a["dir"], `C:\Temp\sub`) {
		t.Errorf("not learned: %q", a)
	}
	if slices.Contains(a["pid"], "4") || slices.Contains(a["pid"], "99") || slices.Contains(a["path"], `C:\evil.exe`) || slices.Contains(a["path"], `C:\Temp\a\..\b`) {
		t.Errorf("learned too much: %q", a)
	}
}
