package sweep

import (
	"slices"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestWindowsReport(t *testing.T) {
	in, _, err := FromReport(`The dropper c:\Program Files\Acme Update\helper.exe adds HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AcmeUpd
and runs C:\Windows\System32\cmd.exe, then mimikatz.exe. It writes %TEMP%\x.dll, uses powershell.exe and C:\Users\Public. Also HKLM\Software\Microsoft\Windows\CurrentVersion\Run.`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range in.Indicators {
		got = append(got, x.Type+" "+x.Value)
	}
	want := []string{`path c:\Program Files\Acme Update\helper.exe`, `path HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AcmeUpd`, "name mimikatz.exe"}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %s", w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%q", got)
	}
}

func TestWindowsMatches(t *testing.T) {
	const hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	facts := &collect.Facts{Windows: &collect.Windows{
		Processes: []collect.WinProcess{{PID: 5, Path: `C:\Users\Public\Evil.EXE`, Name: "Evil.EXE", Cmdline: `"C:\Users\Public\Evil.EXE" -o 203.0.113.9:443 C:\Tools\a b\in.dll`, User: `PC\bob`}},
		Programs:  []collect.WinProgram{{Path: `C:\Users\Public\Evil.EXE`, SHA256: hash}},
		Sockets:   []collect.WinSocket{{Proto: "tcp", Connected: true, LocalAddr: "10.0.0.2", LocalPort: 50000, RemoteAddr: "198.51.100.7", RemotePort: 443, PID: 5}},
		Autoruns:  []collect.WinAutorun{{Kind: "run", Key: `HKEY_USERS\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run`, Name: "AcmeUpd", Value: "x"}},
		Tasks:     []collect.WinTask{{Path: `\Acme\Sync`, Account: "SYSTEM", Actions: []collect.WinAction{{Program: "powershell.exe", Args: `-File C:\ProgramData\s.ps1`}}}},
		Services:  []collect.WinService{{Name: "AcmeSvc", Command: `C:\Acme\svc.exe`, Library: `C:\Acme\l.dll`}},
		Logons:    []collect.WinLogon{{User: "eve", Address: "192.0.2.77"}},
	}}
	for _, x := range []struct{ value, kind string }{
		{`c:\users\public\evil.exe`, KindProcess}, {"evil", KindProcess}, {"evil.exe", KindProcess}, {hash, KindProgram}, {"203.0.113.9", KindProcess},
		{"198.51.100.7", KindConnection}, {"bob", KindProcess}, {`c:\tools\A B\in.dll`, KindProcess}, {`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\acmeupd`, "file"},
		{"sync", "cron"}, {`C:\ProgramData\s.ps1`, "cron"}, {"s.ps1", "cron"}, {"acmesvc", "unit"}, {`C:\ACME\l.dll`, "unit"}, {"192.0.2.77", KindLogon},
		{`C:\Users\Public\Evil.EX`, ""}, {`C:\Users\Public\in.dll`, ""}, {"vil.exe", ""},
	} {
		ind, reason := classify(x.value)
		if reason != "" {
			t.Errorf("%s: %s", x.value, reason)
			continue
		}
		kinds := []string{}
		for _, f := range matchFacts(newMatcher([]Indicator{ind}), facts) {
			kinds = append(kinds, f.kind)
		}
		if x.kind == "" && len(kinds) > 0 || x.kind != "" && !slices.Contains(kinds, x.kind) {
			t.Errorf("%s: %v, want %s", x.value, kinds, x.kind)
		}
	}
}
