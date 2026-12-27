package scan

import (
	"errors"
	"os"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func windowsFacts(t *testing.T) collect.Facts {
	t.Helper()
	data, err := os.ReadFile("../../testdata/facts/windows_server2022.txt")
	if err != nil {
		t.Fatal(err)
	}
	w, errs := collect.WindowsFacts(transport.ParseWindowsSession(data))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return collect.Facts{Host: collect.Host{Hostname: w.Name, Kernel: "Windows", Root: true}, Windows: w}
}

func TestWindowsHostFromFirstScanToAttack(t *testing.T) {
	st := openStore(t)
	first := scanWith(t, st, Meta{}, windowsFacts(t))
	if first.Mode != ModeDeep || first.AutoAccepted < 100 {
		t.Fatalf("mode %s, %d accepted", first.Mode, first.AutoAccepted)
	}
	accept(t, st)
	again := scanWith(t, st, Meta{}, windowsFacts(t))
	for _, f := range again.Findings {
		if f.BaselineStatus == "new" {
			t.Errorf("a second look raises %s %s", f.CheckID, f.Title)
		}
	}
	if len(again.Removed) > 0 || again.ItemsAdded > 0 {
		t.Errorf("removed %v, added %d", again.Removed, again.ItemsAdded)
	}

	f := windowsFacts(t)
	w := f.Windows
	w.Tasks = append(w.Tasks, collect.WinTask{Path: `\Updater`, Account: "SYSTEM", Actions: []collect.WinAction{{Program: `C:\Users\Public\u.exe`}}})
	w.Services = append(w.Services, collect.WinService{Name: "bad", Command: `C:\x\bad.exe`, Start: "Auto"})
	w.Users = append(w.Users, collect.WinUser{Name: "eve", SID: "S-9"})
	w.Admins = append(w.Admins, collect.WinMember{Name: "eve"})
	w.Autoruns = append(w.Autoruns, collect.WinAutorun{Kind: "run", Key: `HKEY_USERS\` + w.Hives[0] + `\Run`, Name: "x", Value: `C:\x\bad.exe`})
	got := map[string]int{}
	for _, fd := range scanWith(t, st, Meta{}, f).Findings {
		if fd.BaselineStatus == "new" || fd.BaselineStatus == "suspicious" {
			got[fd.CheckID]++
		}
	}
	for id, n := range map[string]int{"W6": 1, "S1": 1, "S2": 1, "A1": 2, "S4": 1} {
		if got[id] != n {
			t.Errorf("%s: %d, want %d (%v)", id, got[id], n, got)
		}
	}
}

// What a scan could not read is not gone, and is not new afterwards.
func TestWindowsPartialScans(t *testing.T) {
	st := openStore(t)
	scanWith(t, st, Meta{}, windowsFacts(t))
	accept(t, st)

	f := windowsFacts(t)
	f.Windows.Tasks, f.Windows.Hives = nil, nil
	var others []collect.WinAutorun
	for _, a := range f.Windows.Autoruns {
		if a.Kind != "run" || a.Key[:10] != "HKEY_USERS" {
			others = append(others, a)
		}
	}
	f.Windows.Autoruns = others
	if r := scanWith(t, st, Meta{}, f, errors.New("win-tasks: stopped at its time limit")); len(r.Removed) > 0 {
		t.Errorf("taken as gone: %+v", r.Removed)
	}
	for _, fd := range scanWith(t, st, Meta{}, windowsFacts(t)).Findings {
		if fd.BaselineStatus == "new" {
			t.Errorf("new after a partial scan: %s %s", fd.CheckID, fd.Title)
		}
	}
}
