package checks

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// The checks of Windows hosts. Each reads f.Windows, which is set when they run.

// winEvidence drops empty values.
func winEvidence(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

func winProcEvidence(p collect.WinProcess, more ...string) map[string]string {
	started := ""
	if !p.Started.IsZero() {
		started = p.Started.Format(time.RFC3339)
	}
	return winEvidence(append([]string{"pid", strconv.Itoa(p.PID), "exe", p.Path, "name", p.Name, "user", p.User, "cmdline", p.Cmdline, "started", started}, more...)...)
}

// once drops findings with a key that was already there.
func once(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range in {
		if !seen[f.Key] {
			seen[f.Key] = true
			out = append(out, f)
		}
	}
	return out
}

// ---- W1: program running from a folder where any program can put files ----

type winPlace struct{}

func (winPlace) ID() string        { return "W1" }
func (winPlace) Technique() string { return "T1204.002" }

func (c winPlace) Run(f collect.Facts) []Finding {
	signed := signedPrograms(f.Windows)
	var out []Finding
	for _, p := range f.Windows.Processes {
		if p.Path == "" || !winOddPlace(p.Path) {
			continue
		}
		s := signed[winLower(p.Path)]
		sev, note := High, "It has no signature that Windows accepts."
		switch {
		case s.Status == "Valid":
			sev, note = Medium, "It is signed by "+signerName(s.WinSignature)+". Installers and updaters do this for a moment, and attackers also bring signed programs along."
		case s.Status == "" || !broken(s.Status):
			note = "Driftkey could not check its signature."
		}
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title:    "A program is running from " + short(folderOf(p.Path)),
			Detail:   "Any program can put files in this folder, and installed programs do not live there. Attackers often start their tools from such places. " + note,
			Evidence: winProcEvidence(p, "signature", signerName(s.WinSignature), "sha256", s.SHA256),
			Key:      "W1:" + longNumber.ReplaceAllString(winLower(p.Path), "#")})
	}
	return once(out)
}

// longNumber is a part of a name that is different each time, as in the
// folders and copies that installers make.
var longNumber = regexp.MustCompile(`[0-9]{5,}`)

func folderOf(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i > 0 {
		return p[:i]
	}
	return p
}

// ---- W2: name of a Windows program in the wrong place ----

type winName struct{}

func (winName) ID() string        { return "W2" }
func (winName) Technique() string { return "T1036.005" }

var (
	systemNames = set("svchost", "lsass", "lsaiso", "services", "csrss", "smss", "wininit", "winlogon", "spoolsv", "taskhostw", "dwm",
		"runtimebroker", "dllhost", "sihost", "ctfmon", "userinit", "logonui", "fontdrvhost", "wudfhost", "searchindexer", "taskeng", "taskhost")
	lookAlikes = set("svch0st", "scvhost", "svhost", "svchosts", "svchostt", "svcchost", "lsasss", "isass", "1sass", "lsas", "csrsss", "cssrs", "crss", "expl0rer", "explorerr", "iexplorer", "winlogin", "win1ogon", "rund1132", "rundll", "taskh0st")
	// Windows keeps copies of its programs here while it updates itself.
	systemHome = regexp.MustCompile(`^[a-z]:\\(?:windows|\$windows\.~bt\\.*|windows\.old\\windows)\\(?:system32|syswow64|winsxs\\.*|servicing\\.*|softwaredistribution\\.*)\\[^\\]+$`)
	drivePath  = regexp.MustCompile(`^[a-z]:\\`)
)

func (c winName) Run(f collect.Facts) []Finding {
	signed := signedPrograms(f.Windows)
	var out []Finding
	for _, p := range f.Windows.Processes {
		path := winLower(p.Path)
		name := winBase(winLower(p.Name))
		if path != "" {
			name = winBase(path)
		}
		s := signed[path]
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: Critical, Key: "W2:" + path,
			Evidence: winProcEvidence(p, "signature", signerName(s.WinSignature), "sha256", s.SHA256)}
		switch {
		case lookAlikes[name] && s.Status != "Valid":
			fd.Title = "A program has almost the same name as a part of Windows: " + short(p.Name)
			fd.Detail = "The name differs from that of a Windows program by a letter or two, which is a trick to be overlooked in a list."
			if path == "" {
				fd.Key += name
			}
		case !drivePath.MatchString(path):
			continue
		case systemNames[name] && !systemHome.MatchString(path),
			name == "explorer" && !regexp.MustCompile(`^[a-z]:\\windows\\(?:syswow64\\)?explorer\.exe$`).MatchString(path):
			fd.Title = short(p.Name) + " is running from the wrong folder"
			fd.Detail = "Windows has a program of this name, but runs it only from its own folder. Attackers use such names so that their program looks like a part of Windows."
			if s.OS {
				fd.Severity = High
				fd.Detail += " This file is a real copy of a Windows program, which can be loaded with foreign code by putting a library next to it."
			}
		default:
			continue
		}
		out = append(out, fd)
	}
	return once(out)
}

// ---- W3: server or Office program starts a shell ----

type winServer struct{}

func (winServer) ID() string        { return "W3" }
func (winServer) Technique() string { return "T1505.003" }

var (
	webNames    = set("w3wp", "sqlservr", "httpd", "nginx", "php-cgi", "ws_tomcatservice", "umworkerprocess")
	officeNames = set("winword", "excel", "powerpnt", "outlook", "msaccess", "mspub", "onenote", "visio", "acrord32", "acrobat")
	winRuntimes = set("java", "javaw", "node", "php")
	// spawned are programs that such a parent has little reason to start.
	spawned = set("cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "certutil", "bitsadmin", "bash", "whoami", "net", "net1", "nltest", "systeminfo", "tasklist", "quser", "ipconfig")
)

func (c winServer) Run(f collect.Facts) []Finding {
	byPID := map[int]collect.WinProcess{}
	for _, p := range f.Windows.Processes {
		byPID[p.PID] = p
	}
	name := func(p collect.WinProcess) string {
		if p.Path != "" {
			return winBase(winLower(p.Path))
		}
		return winBase(winLower(p.Name))
	}
	var out []Finding
	for _, p := range f.Windows.Processes {
		up, ok := byPID[p.PPID]
		if !ok || p.PPID == 0 || !spawned[name(p)] {
			continue
		}
		parent := name(up)
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Evidence: winProcEvidence(p, "parent", up.Name, "parent_pid", strconv.Itoa(up.PID), "parent_cmdline", up.Cmdline),
			Key:      "W3:" + parent + ">" + name(p)}
		switch {
		case webNames[parent] || strings.HasPrefix(parent, "tomcat"):
			fd.Title = "The server program " + short(up.Name) + " started " + short(p.Name)
			fd.Detail = "A web or database server has little reason to start a command program. This is what it looks like when someone sends commands through a planted web page or a hole in the server."
		case officeNames[parent]:
			fd.Technique = "T1059"
			fd.Title = short(up.Name) + " started " + short(p.Name)
			fd.Detail = "A document or an email has little reason to start a command program. This is what a harmful macro or attachment does."
		case winRuntimes[parent]:
			fd.Severity = Medium
			fd.Title = "The application program " + short(up.Name) + " started " + short(p.Name)
			fd.Detail = "Build servers and some applications do this. So does a planted web page. Check whether the command belongs to the application."
		default:
			continue
		}
		out = append(out, fd)
	}
	return once(out)
}

// ---- W4: PowerShell command that hides or downloads ----

type winPowerShell struct{}

func (winPowerShell) ID() string        { return "W4" }
func (winPowerShell) Technique() string { return "T1059.001" }

func (c winPowerShell) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, p := range f.Windows.Processes {
		low := winLower(p.Cmdline)
		if !strings.Contains(low, "powershell") && !strings.Contains(low, "pwsh") && winBase(winLower(p.Name)) != "powershell" && winBase(winLower(p.Name)) != "pwsh" {
			continue
		}
		why, bad := psRisk(p.Cmdline)
		if why == "" {
			continue
		}
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title:    "A running PowerShell command looks harmful",
			Detail:   "The command stands out because " + why + ".",
			Evidence: winProcEvidence(p, "decoded", short2(decodeEncoded(p.Cmdline))),
			Key:      "W4:" + textHash(low)}
		if !bad {
			fd.Severity = Medium
			fd.Title = "A running PowerShell command hides what it does"
			fd.Detail += " Management tools such as Ansible and Intune do this too. The evidence shows the decoded text."
		}
		out = append(out, fd)
	}
	return once(out)
}

// short2 keeps enough of a script to judge it.
func short2(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 || r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 1000 {
		return string(r[:1000]) + "..."
	}
	return s
}

// ---- W5: WMI runs something when an event happens ----

type winWMI struct{}

func (winWMI) ID() string        { return "W5" }
func (winWMI) Technique() string { return "T1546.003" }

func (c winWMI) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, w := range f.Windows.WMI {
		if w.Class != "CommandLineEventConsumer" && w.Class != "ActiveScriptEventConsumer" {
			continue
		}
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: Critical,
			Title: "Windows is set to run a hidden command when something happens: " + short(w.Name),
			Detail: "An event subscription in WMI starts a command or script without a file, a task or a service to show for it. Few programs use this, and attackers do to stay on a host. " +
				"Some management agents use it too, so check who set it up.",
			Evidence: winEvidence("name", w.Name, "kind", w.Class, "command", short2(w.Runs), "when", short2(strings.Join(w.Events, "; ")), "namespace", w.Space),
			Key:      "W5:" + strings.ToLower(w.Class+":"+w.Name) + ":" + textHash(w.Runs)}
		switch {
		case w.Name == "BVTConsumer" && strings.EqualFold(w.Runs, "cscript KernCap.vbs"):
			fd.Severity = Low
			fd.Detail = "Old versions of Windows came with this entry, and it does nothing. It is only worth removing."
		case len(w.Events) == 0:
			fd.Severity = High
			fd.Detail += " Nothing triggers it at the moment."
		}
		out = append(out, fd)
	}
	return out
}

// ---- W6: scheduled task ----

type winTask struct{}

func (winTask) ID() string        { return "W6" }
func (winTask) Technique() string { return "T1053.005" }

func (c winTask) Run(f collect.Facts) []Finding {
	signed := signedPrograms(f.Windows)
	var out []Finding
	for _, t := range f.Windows.Tasks {
		for _, a := range t.Actions {
			if a.Program == "" {
				continue
			}
			cmd := strings.TrimSpace(quoted(a.Program) + " " + a.Args)
			why := winRisk(cmd)
			if why == "" {
				continue
			}
			sev := High
			if t.Disabled || winOnlyEncoded(cmd) || signed.trusted(a.Program) && winOddPlace(a.Program) {
				sev = Medium
			}
			state := ""
			if t.Disabled {
				state = "turned off"
			}
			hidden := ""
			if t.Hidden {
				hidden = "yes"
			}
			out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
				Title:    "A scheduled task runs a suspicious command: " + short(t.Path),
				Detail:   "The command stands out because " + why + ". Attackers use scheduled tasks to start their programs again and again.",
				Evidence: winEvidence("task", t.Path, "command", cmd, "user", t.Account, "author", t.Author, "when", strings.Join(t.Triggers, ", "), "state", state, "hidden", hidden),
				Key:      "W6:" + strings.ToLower(t.Path) + ":" + textHash(winLower(cmd))})
		}
	}
	return once(out)
}

func quoted(p string) string {
	if strings.Contains(p, " ") && !strings.HasPrefix(p, `"`) {
		return `"` + p + `"`
	}
	return p
}

// winOnlyEncoded reports a command whose one odd thing is that its PowerShell
// code is encoded.
func winOnlyEncoded(cmd string) bool {
	why, bad := psRisk(cmd)
	return why != "" && !bad && winRisk(cmd) == why
}

// ---- W7: service ----

type winService struct{}

func (winService) ID() string        { return "W7" }
func (winService) Technique() string { return "T1543.003" }

func (c winService) Run(f collect.Facts) []Finding {
	signed := signedPrograms(f.Windows)
	var out []Finding
	for _, s := range f.Windows.Services {
		program, _ := winSplit(winLower(s.Command))
		why, sev := winRisk(s.Command), High
		lib := signed[winLower(s.Library)]
		switch {
		case s.Library != "" && winOddPlace(s.Library):
			why = "Windows loads a library for it from a folder where any program can put files"
		case s.Library != "" && broken(lib.Status):
			why = "Windows loads a library for it that has no signature it accepts, and nearly all such libraries are signed"
		case why != "":
			if signed.trusted(program) && winOddPlace(program) || winOnlyEncoded(s.Command) {
				sev = Medium
			}
		case winShells[winBase(program)]:
			why = "its program is a command program, and a real service has a program of its own"
		default:
			continue
		}
		if s.Start == "Disabled" && !s.Running {
			sev = Medium
		}
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title:    "A suspicious service is set up: " + short(s.Name),
			Detail:   "It stands out because " + why + ". Attackers add or change services because Windows starts them on its own, with full rights.",
			Evidence: winEvidence("service", s.Name, "title", s.Title, "command", s.Command, "library", s.Library, "library_signature", signerName(lib.WinSignature), "sha256", lib.SHA256, "user", s.Account, "start", s.Start),
			Key:      "W7:" + strings.ToLower(s.Name) + ":" + textHash(winLower(s.Command+"\n"+s.Library))})
	}
	return out
}

// ---- W8: started at logon ----

type winStart struct{}

func (winStart) ID() string        { return "W8" }
func (winStart) Technique() string { return "T1547.001" }

var (
	startScript = regexp.MustCompile(`\.(vbs|vbe|js|jse|wsf|wsh|hta|scr|pif|ps1)$`)
	startBatch  = regexp.MustCompile(`\.(bat|cmd)$`)
)

func (c winStart) Run(f collect.Facts) []Finding {
	signed := signedPrograms(f.Windows)
	var out []Finding
	for _, a := range f.Windows.Autoruns {
		if a.Kind != "run" {
			continue
		}
		why := winRisk(a.Value)
		if why == "" {
			continue
		}
		sev := High
		if program, _ := winSplit(a.Value); signed.trusted(program) && winOddPlace(program) || winOnlyEncoded(a.Value) {
			sev = Medium
		}
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title:    "A suspicious command starts at every logon: " + short(a.Name),
			Detail:   "It stands out because " + why + ". Windows runs it when someone logs on, so it survives a restart.",
			Evidence: winEvidence("name", a.Name, "command", a.Value, "key", a.Key),
			Key:      "W8:" + strings.ToLower(a.Key+`\`+a.Name) + ":" + textHash(winLower(a.Value))})
	}
	for _, s := range f.Windows.Startup {
		low := winLower(s.Path)
		sev := High
		if startBatch.MatchString(low) {
			sev = Medium
		} else if !startScript.MatchString(low) {
			continue
		}
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title:    "A script starts at every logon: " + short(s.Path[strings.LastIndexByte(s.Path, '\\')+1:]),
			Detail:   "It is in a startup folder. Programs put shortcuts there, rarely scripts. Read the file to see what it does.",
			Evidence: winEvidence("path", s.Path, "sha256", s.SHA256, "modified", s.Modified.Format(time.RFC3339)),
			Key:      "W8:" + low + ":" + s.SHA256})
	}
	return out
}

// ---- W9: Windows itself is told to start something else ----

type winHook struct{}

func (winHook) ID() string        { return "W9" }
func (winHook) Technique() string { return "T1547.004" }

// logonTools can be opened from the logon screen, before anyone logs on.
var logonTools = set("sethc", "utilman", "osk", "magnify", "narrator", "displayswitch", "atbroker")

func (c winHook) Run(f collect.Facts) []Finding {
	loads := map[string]bool{}
	for _, a := range f.Windows.Autoruns {
		if a.Kind == "appinit" && strings.EqualFold(a.Name, "LoadAppInit_DLLs") && a.Value != "0" {
			loads[strings.ToLower(a.Key)] = true
		}
	}
	var out []Finding
	for _, a := range f.Windows.Autoruns {
		low := winLower(a.Value)
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Evidence: winEvidence("name", a.Name, "command", a.Value, "key", a.Key),
			Key:      "W9:" + strings.Replace(strings.ToLower(a.Key+`\`+a.Name), `\software\wow6432node\`, `\software\`, 1) + ":" + textHash(low)}
		switch {
		case a.Kind == "winlogon" && strings.EqualFold(a.Name, "Shell"):
			if v := strings.Trim(low, `", `); v == "explorer.exe" || v == `c:\windows\explorer.exe` {
				continue
			}
			fd.Title = "Windows starts something other than its desktop at logon"
			fd.Detail = "This setting normally says explorer.exe. Attackers add their own program to it. Kiosk computers and servers without a desktop change it on purpose."
		case a.Kind == "winlogon" && strings.EqualFold(a.Name, "Userinit"):
			if winStockInit(low) {
				continue
			}
			fd.Title = "Windows starts an extra program at logon"
			fd.Detail = "This setting normally names only Windows' own userinit.exe. Anything else in it runs each time someone logs on, and attackers use it to stay."
		case a.Kind == "appinit" && strings.EqualFold(a.Name, "AppInit_DLLs") && strings.Trim(low, ` ",`) != "":
			fd.Technique = "T1546.010"
			fd.Title = "Windows loads an extra library into nearly every program"
			fd.Detail = "Attackers use this old setting to get their code into other programs. A few old drivers and security programs use it too."
			if !loads[strings.ToLower(a.Key)] {
				fd.Severity = Medium
				fd.Detail += " The setting that turns it on is off at the moment."
			}
		case a.Kind == "ifeo":
			target := winBase(winLower(a.Key))
			fd.Technique = "T1546.012"
			if target == "taskmgr" && strings.Contains(low, "procexp") && !winOddPlace(a.Value) {
				fd.Severity = Low
				fd.Title = "Process Explorer opens instead of the Task Manager"
				fd.Detail = "This is an option of Process Explorer, a tool from Microsoft. It is fine if someone chose it."
				break
			}
			fd.Title = "Windows starts another program instead of " + short(target) + ".exe"
			fd.Detail = "A setting meant for debugging replaces this program with another. Developers rarely leave it on, and attackers use it to run their program or to block a security tool."
			if logonTools[target] {
				fd.Severity = Critical
				fd.Technique = "T1546.008"
				fd.Detail = "This program can be opened from the logon screen by anyone, without a password. Replacing it gives whoever reaches that screen, also over remote desktop, full control. There is hardly an innocent reason."
			}
		default:
			continue
		}
		out = append(out, fd)
	}
	// Windows shows some of these settings a second time for 32-bit programs.
	return once(out)
}

func winStockInit(low string) bool {
	seen := false
	for _, part := range strings.Split(low, ",") {
		switch strings.Trim(part, `" `) {
		case "":
		case "userinit.exe", `c:\windows\system32\userinit.exe`, `c:\windows\syswow64\userinit.exe`:
			seen = true
		default:
			return false
		}
	}
	return seen
}

// ---- W10: antivirus off, or told to look away ----

type winDefender struct{}

func (winDefender) ID() string        { return "W10" }
func (winDefender) Technique() string { return "T1562.001" }

var (
	wideFolder = regexp.MustCompile(`^(?:[a-z]:\\?|[a-z]:\\(?:windows|windows\\system32|windows\\temp|users|users\\public|users\\[^\\]+|programdata|program files|program files \(x86\)|temp|tmp|perflogs)\\?|.*\\appdata(?:\\(?:local|roaming))?(?:\\temp)?\\?)(?:\\?\*)*$`)
	codeTypes  = set("exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "hta", "scr", "com", "msi", "sys", "*")
)

func (c winDefender) Run(f collect.Facts) []Finding {
	p := f.Windows.Protection
	if p == nil || !p.Defender {
		return nil // not known, or there is no Defender
	}
	var out []Finding
	add := func(sev Severity, key, title, detail string, ev ...string) {
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev, Title: title, Detail: detail, Evidence: winEvidence(ev...), Key: "W10:" + key})
	}
	mode := strings.ToLower(p.Mode)
	resting := len(p.Other) > 0 || strings.Contains(mode, "passive") || strings.Contains(mode, "edr")
	if !p.RealTime && !resting {
		add(High, "off", "Microsoft Defender is not watching this host",
			"Its real-time protection is off, and Windows names no other antivirus program. Attackers turn it off before they bring their tools. Some people do so for speed.", "mode", p.Mode)
	}
	if resting && !p.RealTime {
		return out // what a resting Defender skips does not matter
	}
	for _, x := range p.Exclusions {
		kind, value, _ := strings.Cut(x, ": ")
		low := winLower(value)
		switch kind {
		case "Path":
			if !wideFolder.MatchString(low) && !winOddPlace(low+`\`) {
				continue
			}
		case "Extension":
			if !codeTypes[strings.TrimPrefix(strings.TrimPrefix(low, "*"), ".")] && low != "*" {
				continue
			}
		case "Process":
			if n := winBase(low); !winShells[n] && !winLoaders[n] && !winOddPlace(low) || n == "java" || n == "node" || n == "python" {
				continue
			}
		default:
			continue
		}
		add(High, strings.ToLower(kind)+":"+low, "Microsoft Defender is told to skip "+short(value),
			"This leaves a place or a kind of file where harmful programs go unnoticed. Attackers add such exceptions for their own tools. Narrow ones for a database or backup program are ordinary, but this one is wide.",
			"kind", kind, "exclusion", value)
	}
	return out
}

// ---- W11: event log cleared ----

type winCleared struct{}

func (winCleared) ID() string        { return "W11" }
func (winCleared) Technique() string { return "T1070.001" }

var logsThatMatter = regexp.MustCompile(`(?i)^(security|system|application|windows powershell)$|powershell|sysmon|defender|taskscheduler|openssh|terminalservices|wmi-activity|winrm`)

func (c winCleared) Run(f collect.Facts) []Finding {
	type group struct {
		collect.WinCleared
		logs   []string
		matter bool
	}
	// Clearing several logs is one act, so an hour of one person is one finding.
	groups := map[string]*group{}
	var order []string
	for _, x := range f.Windows.Cleared {
		k := x.Time.UTC().Format("2006-01-02T15") + ":" + strings.ToLower(x.User)
		g := groups[k]
		if g == nil {
			g = &group{WinCleared: x}
			groups[k] = g
			order = append(order, k)
		}
		if x.Time.Before(g.Time) {
			g.Time = x.Time
		}
		if !slices.Contains(g.logs, x.Log) {
			g.logs = append(g.logs, x.Log)
		}
		g.matter = g.matter || logsThatMatter.MatchString(x.Log)
	}
	var out []Finding
	for _, k := range order {
		g := groups[k]
		if !g.matter {
			continue
		}
		sort.Strings(g.logs)
		sev := High
		if f.CollectedAt.Sub(g.Time) > 30*24*time.Hour {
			sev = Medium
		}
		what := "The " + short(g.logs[0]) + " log was erased"
		if n := len(g.logs); n > 1 {
			what = fmt.Sprintf("%d event logs were erased", n)
		}
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title: what + " by " + short(g.User),
			Detail: "Windows notes when someone empties a log. Attackers do it to remove their traces, and what happened before can no longer be seen on this host. " +
				"It also happens while an image of Windows is prepared, before the host is first used.",
			Evidence: winEvidence("logs", short2(strings.Join(g.logs, ", ")), "user", g.User, "time", g.Time.Format(time.RFC3339)),
			Key:      "W11:" + k})
	}
	return out
}

// ---- W12: logon after many wrong passwords ----

type winGuessed struct{}

func (winGuessed) ID() string        { return "W12" }
func (winGuessed) Technique() string { return "T1110" }

const (
	winGuesses   = 10
	winGuessSpan = time.Hour
)

func (c winGuessed) Run(f collect.Facts) []Finding {
	byAddr := map[string][]collect.WinLogon{}
	for _, l := range f.Windows.Logons {
		if ip := net.ParseIP(l.Address); ip == nil || ip.IsLoopback() || l.Time.IsZero() {
			continue
		}
		byAddr[l.Address] = append(byAddr[l.Address], l)
	}
	admins := map[string]bool{}
	for _, a := range f.Windows.Admins {
		admins[strings.ToLower(a.Name[strings.LastIndexByte(a.Name, '\\')+1:])] = true
	}
	type hit struct {
		logon  collect.WinLogon
		tries  int
		own    int
		names  int
		remote bool
	}
	var out []Finding
	addrs := make([]string, 0, len(byAddr))
	for a := range byAddr {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	for _, addr := range addrs {
		ls := byAddr[addr]
		sort.SliceStable(ls, func(i, j int) bool { return ls[i].Time.Before(ls[j].Time) })
		best := map[string]*hit{}
		var users []string
		first := 0
		var failed []collect.WinLogon
		for _, l := range ls {
			if l.Failed {
				failed = append(failed, l)
				continue
			}
			for first < len(failed) && l.Time.Sub(failed[first].Time) > winGuessSpan {
				first++
			}
			// A key cannot be guessed, and a computer's own account is no person.
			user := strings.ToLower(l.User)
			if len(failed)-first < winGuesses || l.Program == "sshd" && l.Method == "publickey" || strings.HasSuffix(user, "$") || user == "anonymous logon" {
				continue
			}
			h := best[user]
			if h == nil {
				own, names := 0, map[string]bool{}
				for _, x := range failed[first:] {
					names[strings.ToLower(x.User)] = true
					if strings.EqualFold(x.User, l.User) {
						own++
					}
				}
				h = &hit{logon: l, tries: len(failed) - first, own: own, names: len(names)}
				best[user] = h
				users = append(users, user)
			}
			h.remote = h.remote || l.Type == 10
		}
		for _, u := range users {
			h := best[u]
			sev := High
			detail := "This address tried many wrong passwords within an hour and then got in. If nobody was struggling with a password at that time, treat the account as taken over."
			switch {
			case admins[u] && h.remote:
				sev = Critical
				detail += " The account is an administrator and was used over remote desktop, so whoever it was has full control."
			case h.own == 0 && !publicAddress(addr):
				sev = Medium
				detail = "This address tried many wrong passwords, none of them for this account, and then logged on as this account. Behind a shared address, such as a jump host, that can be two different people."
			case h.own == h.tries && !publicAddress(addr):
				sev = Medium
				detail += " All tries were for this one account from inside your network, which is also what an old saved password looks like."
			}
			out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
				Title:  "Someone logged on as " + short(h.logon.User) + " from " + addr + " after " + strconv.Itoa(h.tries) + " wrong passwords",
				Detail: detail,
				Evidence: winEvidence("user", h.logon.User, "address", addr, "failures", strconv.Itoa(h.tries), "accounts_tried", strconv.Itoa(h.names),
					"time", h.logon.Time.Format(time.RFC3339)),
				Key: "W12:" + u + ":" + addr + ":" + h.logon.Time.UTC().Format("2006-01-02")})
		}
	}
	return out
}

// ---- W13: running driver without a valid signature ----

type winDriver struct{}

func (winDriver) ID() string        { return "W13" }
func (winDriver) Technique() string { return "T1014" }

func (c winDriver) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, d := range f.Windows.Drivers {
		odd := winOddPlace(d.Path)
		if !d.Running || !broken(d.Status) && !odd {
			continue
		}
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title:    "A driver without a valid signature is running: " + short(d.Name),
			Detail:   "Drivers have more power than any program and can hide others. Windows normally refuses one without a signature, so this needs a reason, such as very old hardware.",
			Evidence: winEvidence("driver", d.Name, "path", d.Path, "signature", signerName(d.WinSignature), "start", d.Start),
			Key:      "W13:" + winLower(d.Name) + ":" + winLower(d.Path)}
		if odd {
			fd.Title = "A driver was loaded from an unusual folder: " + short(d.Name)
			fd.Detail = "Drivers have more power than any program. This one lies in a folder where any program can put files. Attackers bring old signed drivers with a known hole and load them from such places."
		}
		out = append(out, fd)
	}
	return out
}

// ---- W14: command program with a network connection of its own ----

type winRemote struct{}

func (winRemote) ID() string        { return "W14" }
func (winRemote) Technique() string { return "T1059" }

var (
	netOnly = set("cmd", "wscript", "cscript", "mshta", "nc", "ncat", "nc64", "regsvr32", "rundll32")
	// PowerShell scripts often talk to these: web, mail, directory, files,
	// remote management, databases and DNS.
	knownPorts = map[int]bool{22: true, 25: true, 53: true, 80: true, 88: true, 135: true, 389: true, 443: true, 445: true, 587: true, 636: true, 1433: true, 3268: true, 3269: true, 5985: true, 5986: true, 8080: true, 8443: true, 8530: true, 8531: true, 9389: true}
)

func (c winRemote) Run(f collect.Facts) []Finding {
	byPID := map[int]collect.WinProcess{}
	for _, p := range f.Windows.Processes {
		byPID[p.PID] = p
	}
	var out []Finding
	for _, s := range f.Windows.Sockets {
		p, ok := byPID[s.PID]
		ip := net.ParseIP(s.RemoteAddr)
		if !ok || !s.Connected || ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		name := winBase(winLower(p.Name))
		sev := High
		switch {
		case name == "rundll32" && knownPorts[s.RemotePort]:
			sev = Medium
		case netOnly[name]:
		case (name == "powershell" || name == "pwsh") && !knownPorts[s.RemotePort] && s.RemotePort < 49152:
			if !publicAddress(s.RemoteAddr) {
				sev = Medium
			}
		default:
			continue
		}
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title:    short(p.Name) + " is connected to " + net.JoinHostPort(s.RemoteAddr, strconv.Itoa(s.RemotePort)),
			Detail:   "A command program with a connection of its own is how an attacker controls a host from afar. Check who started it and what is at the other end.",
			Evidence: winProcEvidence(p, "peer", net.JoinHostPort(s.RemoteAddr, strconv.Itoa(s.RemotePort))),
			Key:      "W14:" + name + ":" + s.RemoteAddr})
	}
	return once(out)
}
