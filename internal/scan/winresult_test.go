package scan

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestWindowsResultLists(t *testing.T) {
	f := collect.Facts{Host: collect.Host{Kernel: "Windows", Root: true}, Windows: &collect.Windows{
		Processes: []collect.WinProcess{{PID: 8, Name: "a.exe", Path: `C:\a.exe`}},
		Sockets:   []collect.WinSocket{{Proto: "tcp", Listening: true, LocalPort: 80, PID: 8}, {Proto: "udp", PID: 12}},
		Users:     []collect.WinUser{{Name: "eve", SID: "S-1"}, {Name: "bob", SID: "S-2", Disabled: true}},
		Admins:    []collect.WinMember{{Name: `PC\eve`, SID: "S-1"}, {Name: `DOM\ops`, SID: "S-9"}},
		Keys:      []collect.AuthKey{{User: "S-1"}},
		Tasks:     []collect.WinTask{{Path: `\t`, Disabled: true, Actions: []collect.WinAction{{Program: "p", Args: "-x"}}}},
		Services:  []collect.WinService{{Name: "s", Command: "c"}},
		Drivers:   []collect.WinDriver{{Name: "d", Running: true, WinSignature: collect.WinSignature{Status: "NotSigned"}}},
		Autoruns:  []collect.WinAutorun{{Key: `HKEY_X\Run`, Name: "n", Value: "v"}},
	}}
	r := NewResult(f, nil, nil)
	want := Counts{Processes: 1, Sockets: 2, Users: 3, Keys: 1, Cron: 1, Units: 1, Modules: 1, Files: 1}
	if r.Counts != want {
		t.Errorf("counts %+v", r.Counts)
	}
	if r.Sockets[0].State != "LISTEN" || r.Sockets[0].Procs[0].Name != "a.exe" || r.Sockets[1].Procs[0].Name != "ended" {
		t.Errorf("sockets %+v", r.Sockets)
	}
	if r.Users[0].Shell != "administrator, enabled" || r.Users[1].Shell != "disabled" || r.Keys[0].User != "eve" {
		t.Errorf("users %+v, keys %+v", r.Users, r.Keys)
	}
	if r.Cron[0].Schedule != "disabled" || r.Cron[0].Command != "p -x" || r.Modules[0].Taint != "not signed" || r.Files[0].Path != `HKEY_X\Run\n` {
		t.Errorf("%+v %+v %+v", r.Cron, r.Modules, r.Files)
	}
}
