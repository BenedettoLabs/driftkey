package baseline

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func winFacts(t *testing.T, name string) collect.Facts {
	t.Helper()
	data, err := os.ReadFile("../../testdata/facts/windows_" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	w, _ := collect.WindowsFacts(transport.ParseWindowsSession(data))
	return collect.Facts{Windows: w}
}

func TestWindowsItemsFromRealHosts(t *testing.T) {
	for _, name := range []string{"server2022", "win11"} {
		f := winFacts(t, name)
		n, waits := map[string]int{}, 0
		for _, it := range Derive(f, checks.RunAll(f)) {
			n[it.Kind]++
			if !LowRisk(it) {
				waits++
			}
			if it.Kind == KindFinding {
				continue
			}
			if !OnWindows(it) || !strings.HasPrefix(it.Key, "win:") || !slices.Contains(WindowsSteps[it.Kind], SourceGroup(it)) || it.Label == "" {
				t.Errorf("%s: %+v", name, it)
			}
			fd, ok := DriftFinding(it, nil)
			if !ok || fd.Title == "" || fd.Detail == "" || fd.Technique == "" || fd.Severity == "" || !IsDrift(fd) || strings.HasPrefix(fd.CheckID, "W") || Question(it) == "" {
				t.Errorf("%s: %+v gives %+v", name, it, fd)
			}
			if fd.Severity == checks.Critical || LowRisk(it) && fd.Severity.Rank() >= checks.High.Rank() && it.Data["state"] != "disabled" {
				t.Errorf("%s: an ordinary item is rated %s: %s", name, fd.Severity, fd.Title)
			}
		}
		for _, k := range []string{KindListener, KindUser, KindCron, KindUnit, KindSSHKey, KindFile, KindModule, KindProcessExe} {
			if n[k] == 0 {
				t.Errorf("%s: no %s items", name, k)
			}
		}
		if waits > 35 {
			t.Errorf("%s: %d items wait for a decision", name, waits)
		}
	}
}

// Updates and restarts change versions, folders and generated names.
func TestWindowsItemsStaySteady(t *testing.T) {
	host := func(version, guid, logon, port string) []Item {
		p := 49664
		if port == "b" {
			p = 50001
		}
		w := &collect.Windows{
			Processes: []collect.WinProcess{{PID: 7, Name: "svc.exe", Path: `C:\Program Files\App\` + version + `\svc.exe`}},
			Sockets:   []collect.WinSocket{{Proto: "tcp", Listening: true, LocalAddr: "0.0.0.0", LocalPort: p, PID: 7}, {Proto: "udp", LocalAddr: "::", LocalPort: p + 9, PID: 7}},
			Tasks: []collect.WinTask{{Path: `\GoogleUpdaterTaskSystem` + version + guid, Account: "SYSTEM",
				Actions: []collect.WinAction{{Program: `C:\Program Files (x86)\Google\GoogleUpdater\` + version + `\updater.exe`, Args: "--wake"}}}},
			Services: []collect.WinService{{Name: "CDPUserSvc", Command: `C:\Windows\system32\svchost.exe -k u`}, {Name: "CDPUserSvc_" + logon, Command: `C:\Windows\system32\svchost.exe -k u`},
				{Name: "Other_" + logon, Command: "x"}},
			Drivers: []collect.WinDriver{{Name: "MpKsl" + logon + "0a", Running: true, Path: `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\` + guid + `\MpKslDrv.sys`},
				{Name: "gpu", Running: true, Path: `C:\Windows\System32\DriverStore\FileRepository\gpu.inf_amd64_` + logon + `\gpu.sys`}},
		}
		return Derive(collect.Facts{Windows: w}, nil)
	}
	base := map[string]Item{}
	for _, it := range host("130.0.6679.0", "{11111111-2222-3333-4444-555555555555}", "5c1d2f", "a") {
		base[it.ID()] = it
	}
	if len(base) != 7 {
		t.Fatalf("%d items: %+v", len(base), base)
	}
	d := Diff(base, host("131.0.1.2", "{AAAAAAAA-2222-3333-4444-555555555555}", "7e0a11", "b"))
	if len(d.Added)+len(d.Removed) != 0 {
		t.Errorf("added %+v, removed %+v", d.Added, d.Removed)
	}
	for _, c := range d.Changed {
		if WindowsMoved(c.Old, c.New) {
			t.Errorf("changed: %+v", c)
		}
	}
}

func TestWindowsChanges(t *testing.T) {
	one := func(w collect.Windows) Item {
		its := Derive(collect.Facts{Windows: &w}, nil)
		if len(its) != 1 {
			t.Fatalf("%+v", its)
		}
		return its[0]
	}
	svc := func(cmd, lib string) Item {
		return one(collect.Windows{Services: []collect.WinService{{Name: "s", Command: cmd, Library: lib, Account: "LocalSystem"}}})
	}
	task := func(cmd string, off bool) Item {
		return one(collect.Windows{Tasks: []collect.WinTask{{Path: `\t`, Disabled: off, Account: "SYSTEM", Actions: []collect.WinAction{{Program: cmd}}}}})
	}
	update := func(args string, off bool) Item {
		return one(collect.Windows{Tasks: []collect.WinTask{{Path: `\Microsoft\Windows\WindowsUpdate\Scheduled Start`, Disabled: off, Account: "SYSTEM",
			Actions: []collect.WinAction{{Program: `C:\Windows\system32\sc.exe`, Args: args}}}}})
	}
	user := func(off bool) Item {
		return one(collect.Windows{Users: []collect.WinUser{{Name: "Guest", SID: "S-501", Disabled: off}}})
	}
	drv := func(status string) Item {
		return one(collect.Windows{Drivers: []collect.WinDriver{{Name: "d", Running: true, Path: `C:\Windows\System32\drivers\d.sys`, WinSignature: collect.WinSignature{Status: status, Signer: `CN="Acme, Inc", O=x`}}}})
	}
	for _, tc := range []struct {
		name     string
		old, cur Item
		want     checks.Severity // "" for no change
	}{
		{"service program", svc(`C:\Program Files\A\a.exe`, ""), svc(`C:\Users\Public\b.exe`, ""), checks.High},
		{"service library", svc(`C:\Windows\System32\svchost.exe -k a`, `C:\Windows\System32\a.dll`), svc(`C:\Windows\System32\svchost.exe -k a`, `C:\x\b.dll`), checks.High},
		{"service letters", svc(`C:\Program Files\A\a.exe`, ""), svc(`c:\program files\a\A.EXE`, ""), ""},
		{"task", task("a.exe", false), task(`C:\x\b.exe`, false), checks.High},
		{"task on", task(`C:\x\b.exe`, true), task(`C:\x\b.exe`, false), checks.High},
		{"task off", task(`C:\x\b.exe`, false), task(`C:\x\b.exe`, true), ""},
		{"Windows Update's own task on", update("start wuauserv", true), update("start wuauserv", false), ""},
		{"Windows Update's task, other service", update("start wuauserv", true), update("start evil", false), checks.Low},
		{"account on", user(true), user(false), checks.High},
		{"account off", user(false), user(true), ""},
		{"driver replaced", drv("Valid"), drv("NotSigned"), checks.High},
		{"driver not checked", drv("Valid"), drv(""), ""},
	} {
		if tc.old.ID() != tc.cur.ID() {
			t.Errorf("%s: other keys", tc.name)
		}
		if got := WindowsMoved(tc.old, tc.cur); got != (tc.want != "") {
			t.Errorf("%s: moved %v", tc.name, got)
			continue
		}
		if tc.want != "" {
			if f, _ := DriftFinding(tc.cur, &tc.old); f.Severity != tc.want {
				t.Errorf("%s: %s %s", tc.name, f.Severity, f.Title)
			}
		}
	}
}

// Each update of Defender comes in a folder with a new name.
func TestWindowsSteadyFolders(t *testing.T) {
	a := winSteady(`C:\Windows\SystemTemp\F01B9762-0522-47FA-8667-6C89070B9919MpCommU\mpam-fe_bd.exe`)
	b := winSteady(`C:\Windows\SystemTemp\0A1B9762-1522-57FA-9667-7C89070B9910MpCommU\mpam-fe_bd.exe`)
	if a != b {
		t.Errorf("%s and %s", a, b)
	}
}

func TestWindowsOwnPrograms(t *testing.T) {
	for _, tc := range []struct {
		exe, signer string
		own         bool
	}{
		{`C:\Windows\System32\wsl.exe`, "signed by Microsoft Windows", true},
		{`\\?\C:\Windows\system32\wbem\WMIADAP.EXE`, "signed by Microsoft Windows", true},
		{`C:\Windows\System32\certutil.exe`, "signed by Microsoft Windows", false},
		{`C:\Windows\System32\x.exe`, "not signed", false},
		{`C:\Windows\System32\x.exe`, "", false},
		{`C:\Windows\Temp\x.exe`, "signed by Microsoft Windows", false},
		{`C:\Program Files\A\a.exe`, "signed by Microsoft Corporation", false},
		{`C:\Windows\SystemTemp\F01B9762-0522-47FA-8667-6C89070B9919MpCommU\mpam-fe_bd.exe`, "signed by Microsoft Corporation", true},
		{`C:\Windows\SystemTemp\E4B9C7D5-7F24-452A-8A45-42E8EB058646\MpSigStub.exe`, "signed by Microsoft Corporation", true},
		{`C:\Windows\SystemTemp\E4B9C7D5-7F24-452A-8A45-42E8EB058646\MpSigStub.exe`, "not signed", false},
		{`C:\Windows\SystemTemp\E4B9C7D5-7F24-452A-8A45-42E8EB058646\MpSigStub.exe`, "", false},
	} {
		if got := StockCopy(winItem(KindProcessExe, "win-processes", "k", "l", "exe", tc.exe, "signer", tc.signer), nil); got != tc.own {
			t.Errorf("%s, %s: %v", tc.exe, tc.signer, got)
		}
	}
}

func TestWindowsAdministrators(t *testing.T) {
	its := Derive(collect.Facts{Windows: &collect.Windows{Name: "PC1", Admins: []collect.WinMember{{Name: `pc1\Ann`, SID: "S-1"}, {Name: `CORP\Domain Admins`}}}}, nil)
	if len(its) != 2 || its[0].Data["name"] != "Ann" || its[1].Key != `win:admin:corp\domain admins` {
		t.Fatalf("%+v", its)
	}
	if f, _ := DriftFinding(its[0], nil); f.Severity != checks.High || f.Title != "Ann is now an administrator" || LowRisk(its[0]) {
		t.Errorf("%+v", f)
	}
}
