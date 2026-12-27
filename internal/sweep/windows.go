package sweep

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Windows takes capital and small letters for the same, and its paths and
// registry keys have spaces, so indicators are compared differently in what
// comes from a Windows host.

// KindWMI is a command that WMI starts, KindLogon a login to Windows.
const (
	KindWMI     = "wmi_subscription"
	KindProgram = "program"
	KindLogon   = "windows_login"
)

var (
	winDrive = regexp.MustCompile(`^(?:\\\\\?\\)?[A-Za-z]:\\`)
	winHive  = regexp.MustCompile(`(?i)^(?:hklm|hkcu|hku|hkey_[a-z_]+):?\\`)
	winVar   = regexp.MustCompile(`^%[A-Za-z()0-9_]+%\\`)
	// winInText finds paths in prose. One with spaces is only known to end
	// where a file ending is.
	winInText = regexp.MustCompile(`(?i)\b[a-z]:\\(?:[^\\/:*?"<>|\r\n,;]{1,80}\\)*[^\\/:*?"<>|\r\n,;]{1,80}?\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|lnk|msi|com|cpl|dat|bin|tmp|txt|log|zip|iso|job|xml)\b`)
)

// winPath reads a Windows path or registry key. known is false for anything
// else; a reason says why one cannot be searched.
func winPath(s string) (path, reason string, known bool) {
	switch {
	case winDrive.MatchString(s), winHive.MatchString(s):
		s = strings.TrimRight(strings.TrimPrefix(s, `\\?\`), `\`)
		if len(s) < 4 {
			return "", "a whole drive matches nothing useful", true
		}
		return s, "", true
	case winVar.MatchString(s):
		return "", `depends on the account; give the file's name alone, or its full path starting with a drive such as C:\`, true
	}
	return "", "", false
}

// winForm is how a Windows path or registry value is compared.
func winForm(s string) string {
	s = strings.ToLower(strings.TrimPrefix(s, `\\?\`))
	hive := winHive.FindString(s)
	if hive == "" {
		return s
	}
	rest := s[len(hive):]
	switch strings.TrimRight(hive, `:\`) {
	case "hklm", "hkey_local_machine":
		return `hklm\` + rest
	case "hku", "hkey_users":
		_, rest, _ = strings.Cut(rest, `\`) // whose settings they are
	}
	return `hkcu\` + rest
}

// takeWinPaths picks the Windows paths out of a report and returns the text
// without them.
func takeWinPaths(text string) (paths []string, rest string) {
	rest = winInText.ReplaceAllStringFunc(text, func(p string) string {
		paths = append(paths, p)
		return " "
	})
	return paths, rest
}

// Programs and folders that nearly every Windows host has.
var winOrdinary = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`administrator administrators guest system everyone localservice networkservice defaultaccount trustedinstaller
		powershell pwsh cmd conhost explorer svchost services lsass lsaiso csrss smss wininit winlogon spoolsv taskhostw dllhost rundll32 regsvr32 mshta wscript cscript
		wmic wmiprvse schtasks taskeng certutil bitsadmin msiexec reg regedit regedt32 net net1 netsh ipconfig whoami systeminfo tasklist taskkill quser query nltest
		vssadmin wbadmin bcdedit wevtutil sc icacls takeown attrib robocopy xcopy curl tar ssh sshd wsmprovhost winrshost msbuild installutil regasm regsvcs cmstp
		notepad calc msedge chrome firefox iexplore winword excel outlook powerpnt w3wp sqlservr psexec psexesvc teamviewer anydesk python java javaw node
		ntdll.dll kernel32.dll user32.dll advapi32.dll comsvcs.dll ntoskrnl ntds.dit sam security software desktop.ini hosts`) {
		winOrdinary[n] = true
	}
	// Tools a person installs are worth finding by name.
	for _, n := range []string{"psexec", "psexesvc", "teamviewer", "anydesk"} {
		delete(winOrdinary, n)
	}
}

func winPlain(name string) bool {
	low := strings.ToLower(name)
	return winOrdinary[low] || winOrdinary[strings.TrimSuffix(low, ".exe")]
}

// winEveryHost reports a path that says nothing: a folder of Windows itself, a
// known program in it, or a registry key without the name of a value.
func winEveryHost(p string) bool {
	low := winForm(p)
	if strings.HasPrefix(low, "hk") {
		last := low[strings.LastIndexByte(low, '\\')+1:]
		switch last {
		case "run", "runonce", "winlogon", "services", "image file execution options", "windows", "currentversion", "software", "microsoft", "policies", "explorer", "lsa", "schedule", "taskcache", "tasks":
			return true
		}
		return false
	}
	i := strings.LastIndexByte(low, '\\')
	dir, base := low[:i], low[i+1:]
	switch {
	case strings.HasPrefix(low, `c:\windows\`) && winPlain(base):
		return true
	case strings.Contains(base, "."):
		return false
	}
	switch dir {
	case "c:":
		switch base {
		case "windows", "users", "programdata", "program files", "program files (x86)", "temp", "perflogs":
			return true
		}
	case `c:\windows`, `c:\users`:
		return base == "system32" || base == "syswow64" || base == "temp" || base == "tasks" || base == "public" || base == "default"
	}
	return false
}

// winPathIs checks a value that is one path or registry value.
func (m *matcher) winPathIs(v string, hit func(int)) {
	if v == "" {
		return
	}
	low := winForm(v)
	for _, i := range m.winPaths[low] {
		hit(i)
	}
	m.winName(low[strings.LastIndexByte(low, '\\')+1:], hit)
}

// winName checks a value that is one name, with or without its ending.
func (m *matcher) winName(v string, hit func(int)) {
	low := strings.ToLower(v)
	for _, i := range m.winNames[low] {
		hit(i)
	}
	if short, ok := strings.CutSuffix(low, ".exe"); ok {
		for _, i := range m.winNames[short] {
			hit(i)
		}
	}
}

// winAccount checks "DOMAIN\name", as an account and by its name.
func (m *matcher) winAccount(v string, hit func(int)) {
	m.winName(v[strings.LastIndexByte(v, '\\')+1:], hit)
}

// winText searches a command line of a Windows host.
func (m *matcher) winText(s string, hit func(int)) {
	if s == "" {
		return
	}
	m.text(s, hit)
	low := strings.ToLower(s)
	for p, list := range m.winPaths {
		for from := 0; ; {
			at := strings.Index(low[from:], p)
			if at < 0 {
				break
			}
			a, b := from+at, from+at+len(p)
			if !wordByte(low, a-1) && (b == len(low) || low[b] == '\\' || isBreak(rune(low[b]))) {
				for _, i := range list {
					hit(i)
				}
				break
			}
			from = a + 1
		}
	}
	if len(m.winNames) == 0 {
		return
	}
	for _, w := range strings.FieldsFunc(low, func(r rune) bool { return isBreak(r) || r == '\\' || r == '/' }) {
		m.winName(w, hit)
	}
}

// matchWindows finds the indicators in one scan of a Windows host.
func matchWindows(m *matcher, w *collect.Windows, c *collector) {
	hit := c.hit
	procs := make(map[int]*collect.WinProcess, len(w.Processes))
	for i := range w.Processes {
		procs[w.Processes[i].PID] = &w.Processes[i]
	}
	for _, s := range w.Sockets {
		p, who := procs[s.PID], ""
		if p != nil {
			who = " (" + p.Name + ")"
		}
		if s.Listening || s.Proto == "udp" {
			c.record(baseline.KindListener, func() string { return fmt.Sprintf("%s %s:%d%s", s.Proto, s.LocalAddr, s.LocalPort, who) })
		} else {
			c.record(KindConnection, func() string {
				return fmt.Sprintf("%s %s%s -> %s%s%s", s.Proto, s.LocalAddr, port(s.LocalPort), s.RemoteAddr, port(s.RemotePort), who)
			})
		}
		m.address(s.LocalAddr, hit)
		m.address(s.RemoteAddr, hit)
		if p != nil {
			m.winPathIs(p.Path, hit)
			m.winName(p.Name, hit)
		}
	}
	for i := range w.Processes {
		p := &w.Processes[i]
		prog := p.Path
		if prog == "" {
			prog = p.Name
		}
		c.record(KindProcess, fixed(prog))
		m.winPathIs(p.Path, hit)
		m.winName(p.Name, hit)
		c.where = func() string { return prog + ": " + p.Cmdline }
		m.winText(p.Cmdline, hit)
		c.where = func() string { return prog + " (run by " + p.User + ")" }
		m.winAccount(p.User, hit)
	}
	for _, p := range w.Programs {
		c.record(KindProgram, fixed(p.Path))
		m.winPathIs(p.Path, hit)
		m.hash(p.SHA256, hit)
	}
	for _, u := range w.Users {
		c.record(baseline.KindUser, func() string {
			state := "enabled"
			if u.Disabled {
				state = "disabled"
			}
			return fmt.Sprintf("%s (%s account)", u.Name, state)
		})
		m.winName(u.Name, hit)
	}
	for _, a := range w.Admins {
		c.record(baseline.KindUser, fixed(a.Name+" (member of Administrators)"))
		m.winAccount(a.Name, hit)
	}
	for _, k := range w.Keys {
		c.record(baseline.KindSSHKey, func() string { return fmt.Sprintf("%s key %s (%s)", k.Type, k.Fingerprint, k.File) })
		m.key(k.Fingerprint, hit)
		m.winPathIs(k.File, hit)
		m.text(k.Comment, hit)
	}
	for _, s := range w.Services {
		c.record(baseline.KindUnit, func() string {
			runs := s.Command
			if s.Library != "" {
				runs += " with " + s.Library
			}
			return "Service " + s.Name + ": " + runs
		})
		m.winName(s.Name, hit)
		m.winName(s.Title, hit)
		m.winText(s.Command, hit)
		m.winPathIs(s.Library, hit)
		m.winAccount(s.Account, hit)
	}
	for _, d := range w.Drivers {
		c.record(baseline.KindModule, fixed("Driver "+d.Name+" ("+d.Path+")"))
		m.winName(d.Name, hit)
		m.winPathIs(d.Path, hit)
	}
	for _, t := range w.Tasks {
		var cmds []string
		for _, a := range t.Actions {
			if a.Program != "" {
				cmds = append(cmds, strings.TrimSpace(a.Program+" "+a.Args))
			}
		}
		cmd := strings.Join(cmds, "; ")
		c.record(baseline.KindCron, func() string { return fmt.Sprintf("Task %s: %s (as %s)", t.Path, cmd, t.Account) })
		m.winName(t.Path[strings.LastIndexByte(t.Path, '\\')+1:], hit)
		m.winAccount(t.Account, hit)
		m.winText(cmd, hit)
	}
	for _, a := range w.Autoruns {
		c.record(baseline.KindFile, func() string {
			if a.Kind == "run" {
				return "Starts at logon: " + a.Name + ": " + a.Value
			}
			return a.Key + `\` + a.Name + ": " + a.Value
		})
		m.winPathIs(a.Key+`\`+a.Name, hit)
		m.winText(a.Value, hit)
	}
	for _, x := range w.WMI {
		c.record(KindWMI, fixed(x.Class+" "+x.Name+": "+x.Runs))
		m.winName(x.Name, hit)
		m.winText(x.Runs, hit)
	}
	for _, s := range w.Startup {
		c.record(baseline.KindFile, fixed("In a startup folder: "+s.Path))
		m.winPathIs(s.Path, hit)
		m.hash(s.SHA256, hit)
	}
	for _, l := range w.Logons {
		c.record(KindLogon, func() string {
			what := "login"
			if l.Failed {
				what = "failed login"
			}
			return what + " of " + l.User + " from " + l.Address
		})
		m.address(l.Address, hit)
		m.winAccount(l.User, hit)
	}
}

// matchWindowsItem finds the indicators in a baseline item of a Windows host.
func matchWindowsItem(m *matcher, c *collector, it store.Item, d map[string]string) {
	hit := c.hit
	m.address(d["addr"], hit)
	m.key(d["fingerprint"], hit)
	for _, k := range []string{"exe", "path", "file", "library"} {
		m.winPathIs(d[k], hit)
	}
	for _, k := range []string{"name", "title", "process"} {
		m.winName(d[k], hit)
	}
	m.winAccount(d["user"], hit)
	for _, k := range []string{"command", "exec_start", "content"} {
		m.winText(d[k], hit)
	}
	if it.Kind == baseline.KindCron {
		m.winName(d["source"][strings.LastIndexByte(d["source"], '\\')+1:], hit)
	}
	if it.Kind == baseline.KindFile {
		m.hash(d["sha256"], hit)
	}
}
