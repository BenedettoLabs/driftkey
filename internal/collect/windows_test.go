package collect

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func winSample(t *testing.T, name string) *Windows {
	t.Helper()
	data, err := os.ReadFile("../../testdata/facts/windows_" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	w, errs := WindowsFacts(transport.ParseWindowsSession(data))
	if len(errs) > 0 {
		t.Errorf("%s: %v", name, errs)
	}
	return w
}

func TestWindowsFactsFromRealHosts(t *testing.T) {
	for name, server := range map[string]bool{"server2022": true, "win11": false} {
		w := winSample(t, name)
		if w.Server != server || !strings.HasPrefix(w.Edition, "Microsoft Windows") || w.Booted.Year() != 2026 || w.Domain != "" {
			t.Errorf("%s: host %q %q %v %v", name, w.Name, w.Edition, w.Server, w.Booted)
		}
		if len(w.Processes) == 0 || len(w.Programs) == 0 || len(w.Users) == 0 || len(w.Admins) == 0 || len(w.Keys) == 0 || len(w.Services) == 0 ||
			len(w.Drivers) == 0 || len(w.Tasks) == 0 || len(w.Autoruns) == 0 || len(w.WMI) == 0 || len(w.Startup) == 0 || len(w.Logons) == 0 || w.Protection == nil {
			t.Errorf("%s: a list is empty: %+v", name, w)
		}
		listening, connected := 0, 0
		for _, s := range w.Sockets {
			if s.Listening {
				listening++
			}
			if s.Connected && s.RemotePort > 0 {
				connected++
			}
		}
		if listening == 0 || connected == 0 {
			t.Errorf("%s: %d listening, %d connected", name, listening, connected)
		}
		for _, p := range w.Processes {
			if strings.Contains(p.Cmdline, "DKSTEP") || p.PID == 0 {
				t.Errorf("%s: the scan reports itself: %+v", name, p)
			}
		}
		actions, signed := 0, 0
		for _, x := range w.Tasks {
			actions += len(x.Actions)
		}
		for _, p := range w.Programs {
			if p.Status == "Valid" && p.Signer != "" && len(p.SHA256) == 64 {
				signed++
			}
		}
		if actions == 0 || signed == 0 || w.WMI[0].Name != "SCM Event Log Consumer" || len(w.WMI[0].Events) != 1 {
			t.Errorf("%s: %d actions, %d signed, WMI %+v", name, actions, signed, w.WMI[0])
		}
		if k := w.Keys[0]; k.User != "administrators" || k.Type != "ssh-ed25519" {
			t.Errorf("%s: key %+v", name, k)
		}
	}
}

func winSteps(id string, rows ...[]string) map[string]transport.WinStep {
	res := map[string]transport.WinStep{}
	for _, c := range transport.WindowsCollectors() {
		res[c.ID()] = transport.WinStep{}
	}
	s := res[id]
	s.Rows = rows
	res[id] = s
	return res
}

func proc(pid, ppid, started, name string) []string {
	return []string{"proc", pid, ppid, "0", started, "u", `C:\x\` + name, name, name}
}

func TestWindowsLeavesOutOnlyItself(t *testing.T) {
	names := func(rows ...[]string) string {
		w, _ := WindowsFacts(winSteps("win-processes", rows...))
		var s []string
		for _, p := range w.Processes {
			s = append(s, p.Name)
		}
		return strings.Join(s, " ")
	}
	base := [][]string{
		{"self", "50"}, proc("0", "0", "116444736010000000", "Idle"), proc("10", "4", "116444736020000000", "sshd.exe"),
		proc("40", "10", "116444736030000000", "cmd.exe"), proc("50", "40", "116444736040000000", "powershell.exe"),
		proc("51", "40", "116444736040000000", "conhost.exe"), proc("60", "10", "116444736030000000", "powershell.exe"),
	}
	if got := names(base...); got != "sshd.exe powershell.exe" {
		t.Errorf("left %q", got)
	}
	// Someone's own shell that ran the collection script stays.
	if got := names([]string{"self", "50"}, proc("30", "4", "116444736020000000", "explorer.exe"),
		proc("40", "30", "116444736030000000", "cmd.exe"), proc("50", "40", "116444736040000000", "powershell.exe")); got != "explorer.exe cmd.exe" {
		t.Errorf("left %q", got)
	}
	// The number of a parent that ended was given to a younger process.
	w, _ := WindowsFacts(winSteps("win-processes", proc("7", "8", "116444736020000000", "old.exe"), proc("8", "0", "116444736090000000", "new.exe")))
	if len(w.Processes) != 2 || w.Processes[0].PPID != 0 {
		t.Errorf("%+v", w.Processes)
	}
	// Two that name each other must not hang it.
	names([]string{"self", "1"}, proc("1", "2", "116444736020000000", "cmd.exe"), proc("2", "1", "116444736020000000", "cmd.exe"))
}

func TestWindowsFactsSayWhatIsMissing(t *testing.T) {
	steps := winSteps("win-tasks", []string{"task", `\a`, "3"})
	s := steps["win-tasks"]
	s.Cut, s.Problems = true, []string{"NoAccess: \x1b[2Jdenied"}
	steps["win-tasks"] = s
	delete(steps, "win-users")
	w, errs := WindowsFacts(steps)
	if len(w.Tasks) != 1 || len(errs) != 3 {
		t.Fatalf("%d tasks, %v", len(w.Tasks), errs)
	}
	for _, e := range errs {
		if !strings.HasPrefix(e.Error(), "win-") || strings.Contains(e.Error(), "\x1b") {
			t.Errorf("%q", e)
		}
	}
	if w.Protection != nil {
		t.Error("protection is claimed to be known")
	}
}

func TestWindowsFactsParts(t *testing.T) {
	w, _ := WindowsFacts(winSteps("win-users", []string{"!", "x"}, []string{"net", "Members"}, []string{"net", ""}, []string{"net", "-------"},
		[]string{"net", "Administrator"}, []string{"net", `CORP\Domain Admins`}, []string{"net", "The command completed successfully."}))
	if len(w.Admins) != 2 || w.Admins[1].Name != `CORP\Domain Admins` {
		t.Errorf("from net: %+v", w.Admins)
	}
	w, _ = WindowsFacts(winSteps("win-wmi", []string{"filter", "s", "f", "ns", "WQL", "select 1"},
		[]string{"consumer", "s", "CommandLineEventConsumer", "c", "cmd /c x"}, []string{"consumer", "s", "ActiveScriptEventConsumer", "d", "", "", "VBScript", "", "evil()"},
		[]string{"binding", "s", "f", "CommandLineEventConsumer", "c"}, []string{"binding", "s", "gone", "ActiveScriptEventConsumer", "d"}))
	if len(w.WMI) != 2 || w.WMI[0].Runs != "cmd /c x" || w.WMI[0].Events[0] != "select 1" || w.WMI[1].Runs != "evil()" || w.WMI[1].Events[0] != "gone" {
		t.Errorf("WMI: %+v", w.WMI)
	}
	w, _ = WindowsFacts(winSteps("win-sshkeys", []string{"file", "user", "S-1", `C:\u\k`}, []string{"line", "user", `C:\u\k`, "# note"},
		[]string{"line", "user", `C:\u\k`, "not a key"}, []string{"line", "config", `C:\c`, "Port 22"}, []string{"line", "user", "elsewhere", "x"}))
	if len(w.Keys) != 1 || w.Keys[0].Type != KeyUnreadable || w.Keys[0].User != "S-1" {
		t.Errorf("keys: %+v", w.Keys)
	}
	if got := fileTime("134428621173605730"); got.Format(time.DateOnly) != "2026-12-27" {
		t.Errorf("time %v", got)
	}
	for _, s := range []string{"", "x", "-5", "0", "9223372036854775807"} {
		if !fileTime(s).IsZero() {
			t.Errorf("%q is a time", s)
		}
	}
}

func FuzzWindowsFacts(f *testing.F) {
	data, _ := os.ReadFile("../../testdata/facts/windows_server2022.txt")
	f.Add(data[:min(len(data), 20000)])
	f.Add([]byte("DKSTEP win-host\nhost\t\nDKEND 1\nDKSTEP win-processes\nself\t1\nproc\t1\nDKEND 2\n"))
	f.Fuzz(func(t *testing.T, b []byte) { WindowsFacts(transport.ParseWindowsSession(b)) })
}

func TestWindowsDefenderStopped(t *testing.T) {
	steps := map[string]transport.WinStep{}
	for _, c := range transport.WindowsCollectors() {
		steps[c.ID()] = transport.WinStep{}
	}
	for code, known := range map[string]bool{"0x800106ba": true, "0x800106b5": true, "0x8001071a": true, "0x800106BE": true, "0x80041003": false} {
		steps["win-protection"] = transport.WinStep{WinOutput: transport.WinOutput{
			Problems: []string{"HRESULT " + code + ",Microsoft.Management: Operation failed"}}}
		_, errs := WindowsFacts(steps)
		if len(errs) != 1 || strings.Contains(errs[0].Error(), "Defender's service did not answer") != known {
			t.Errorf("%s: got %v", code, errs)
		}
	}
}
