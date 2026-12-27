package baseline

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Items of Windows hosts use the kinds that Linux has, so everything that
// lists, searches or reviews items works for both: a scheduled task is a cron
// item, a service a unit, a driver a module, a logon entry a file. Their data
// has "os", and "from" names the script they came from. What they mean differs,
// so each rule here is asked first for them.

const windowsOS = "windows"

// OnWindows reports an item of a Windows host.
func OnWindows(it Item) bool { return it.Data["os"] == windowsOS }

// WindowsSteps are the scripts that fill each kind of item.
var WindowsSteps = map[string][]string{
	KindListener: {"win-sockets"}, KindUser: {"win-users"}, KindCron: {"win-tasks"}, KindUnit: {"win-services"},
	KindSSHKey: {"win-sshkeys"}, KindFile: {"win-autoruns", "win-startup"}, KindModule: {"win-drivers"}, KindProcessExe: {"win-processes"},
}

var (
	winGUID    = regexp.MustCompile(`\{?\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?`) // may go on with a name
	winVersion = regexp.MustCompile(`\d+(?:[._-]\d+){2,}`)
	// Windows makes a copy of some services for each logon, and Defender loads
	// a driver under a new name with each update.
	winPerLogon = regexp.MustCompile(`_[0-9a-f]{4,8}$`)
	winScanner  = regexp.MustCompile(`^mpksl[0-9a-f]{8}$`)
)

// winSteady is a name, path or command without the parts that an update or a
// restart changes: versions and generated identifiers.
func winSteady(s string) string {
	return winVersion.ReplaceAllString(winGUID.ReplaceAllString(checks.WinPath(s), "{#}"), "#")
}

func winItem(kind, from, key, text string, kv ...string) Item {
	it := Item{Kind: kind, Key: "win:" + key, Label: text, Data: map[string]string{"os": windowsOS, "from": from}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			it.Data[kv[i]] = kv[i+1]
		}
	}
	return it
}

// winSigner is who signed a file, for people: "" when not known.
func winSigner(s collect.WinSignature) string {
	switch s.Status {
	case "", "UnknownError", "NotSupportedFileFormat":
		return ""
	case "Valid":
		_, name, _ := strings.Cut(s.Signer, "CN=")
		if rest, ok := strings.CutPrefix(name, `"`); ok {
			name, _, _ = strings.Cut(rest, `"`)
		} else {
			name, _, _ = strings.Cut(name, ",")
		}
		return "signed by " + name
	case "NotSigned":
		return "not signed"
	}
	return "bad signature"
}

// deriveWindows builds the items of a Windows host.
func deriveWindows(w *collect.Windows, add func(Item)) {
	procs := make(map[int]collect.WinProcess, len(w.Processes))
	for _, p := range w.Processes {
		procs[p.PID] = p
	}
	for _, s := range w.Sockets {
		if s.Proto == "tcp" && !s.Listening {
			continue
		}
		p := procs[s.PID]
		port := strconv.Itoa(s.LocalPort)
		if s.LocalPort >= 49152 {
			// Windows hands these out, other ones after each restart. A UDP
			// socket there is mostly a question waiting for its answer.
			if s.Proto == "udp" {
				continue
			}
			port = "49152 or above"
		}
		name := p.Name
		if name == "" && s.PID == 4 {
			name = "System"
		}
		addr := s.LocalAddr
		if addr == "::" {
			addr = "0.0.0.0" // nearly every program opens both, which is one decision
		}
		add(winItem(KindListener, "win-sockets", fmt.Sprintf("%s:%s:%s:%s", s.Proto, part(addr), port, part(strings.ToLower(name))),
			fmt.Sprintf("%s %s:%s (%s)", s.Proto, addr, port, orUnknown(name)),
			"proto", s.Proto, "addr", addr, "port", port, "process", name, "exe", p.Path))
	}

	names := map[string]string{} // by SID
	for _, u := range w.Users {
		names[u.SID] = u.Name
		state := "enabled"
		if u.Disabled {
			state = "disabled"
		}
		add(winItem(KindUser, "win-users", part(strings.ToLower(u.Name))+":"+part(u.SID), fmt.Sprintf("%s (%s account)", u.Name, state),
			"name", u.Name, "sid", u.SID, "state", state))
	}
	for _, a := range w.Admins {
		name := a.Name
		if host, rest, ok := strings.Cut(name, `\`); ok && strings.EqualFold(host, w.Name) {
			name = rest
		}
		add(winItem(KindUser, "win-users", "admin:"+part(strings.ToLower(name)), name+" (member of Administrators)",
			"name", name, "member_of", "Administrators"))
	}

	for _, t := range w.Tasks {
		var cmds []string
		for _, a := range t.Actions {
			switch {
			case a.Program != "":
				cmds = append(cmds, strings.TrimSpace(a.Program+" "+a.Args))
			case a.Class != "":
				cmds = append(cmds, "a part of an installed program "+a.Class)
			}
		}
		cmd := strings.Join(cmds, "; ")
		state := ""
		if t.Disabled && !winUpdateTask(t.Path, cmd) {
			state = "disabled"
		}
		add(winItem(KindCron, "win-tasks", part(winSteady(t.Path)), fmt.Sprintf("Task %s: %s (as %s)", t.Path, cmd, t.Account),
			"source", t.Path, "user", t.Account, "command", label(cmd), "command_hash", short(winSteady(cmd)), "schedule", strings.Join(t.Triggers, ", "),
			"program", winPrograms(t.Actions), "author", t.Author, "state", state))
	}

	services := map[string]string{}
	for _, s := range w.Services {
		services[strings.ToLower(s.Name)] = s.Command
	}
	for _, s := range w.Services {
		key := strings.ToLower(s.Name)
		if own := winPerLogon.ReplaceAllString(key, ""); own != key {
			if cmd, ok := services[own]; ok && cmd == s.Command {
				continue
			}
			key = own + "_#"
		}
		runs := s.Command
		if s.Library != "" {
			runs += " with " + s.Library
		}
		add(winItem(KindUnit, "win-services", part(key), fmt.Sprintf("Service %s: %s", s.Name, runs),
			"name", s.Name, "title", s.Title, "exec_start", s.Command, "library", s.Library, "user", s.Account, "exec_hash", short(winSteady(s.Command+"\n"+s.Library+"\n"+s.Account))))
	}

	keys := make([]collect.AuthKey, len(w.Keys))
	for i, k := range w.Keys {
		switch name := names[k.User]; {
		case k.User == "administrators":
			k.User = "any administrator"
		case name != "":
			k.User = name
		}
		keys[i] = k
	}
	for _, it := range keyItems(keys) {
		it.Key = "win:" + it.Key
		it.Data["os"], it.Data["from"] = windowsOS, "win-sshkeys"
		add(it)
	}

	for _, a := range w.Autoruns {
		// The other settings are only of interest when a check reports them.
		if a.Kind != "run" {
			continue
		}
		where := a.Key + `\` + a.Name
		hive := ""
		if rest, ok := strings.CutPrefix(a.Key, `HKEY_USERS\`); ok {
			hive, _, _ = strings.Cut(rest, `\`)
		}
		add(winItem(KindFile, "win-autoruns", "run:"+part(strings.ToLower(where)), fmt.Sprintf("Starts at logon: %s: %s", a.Name, a.Value),
			"path", where, "name", a.Name, "content", label(a.Value), "sha256", short(winSteady(a.Value)), "account", names[hive], "hive", hive))
	}
	for _, s := range w.Startup {
		if strings.HasSuffix(strings.ToLower(s.Path), `\desktop.ini`) {
			continue
		}
		add(winItem(KindFile, "win-startup", "startup:"+part(strings.ToLower(s.Path)), "In a startup folder: "+s.Path,
			"path", s.Path, "sha256", s.SHA256, "size", strconv.FormatInt(s.Size, 10)))
	}

	for _, d := range w.Drivers {
		if !d.Running {
			continue
		}
		key := strings.ToLower(d.Name)
		if winScanner.MatchString(key) {
			key = "mpksl#"
		}
		add(winItem(KindModule, "win-drivers", part(key), fmt.Sprintf("Driver %s (%s)", d.Name, d.Path),
			"name", d.Name, "path", d.Path, "path_hash", short(winDriverPath(d.Path)), "signer", winSigner(d.WinSignature)))
	}

	signed := map[string]string{}
	for _, p := range w.Programs {
		signed[checks.WinPath(p.Path)] = winSigner(p.WinSignature)
	}
	for _, p := range w.Processes {
		if p.Path == "" {
			continue
		}
		add(winItem(KindProcessExe, "win-processes", part(winSteady(p.Path)), p.Path, "exe", p.Path, "signer", signed[checks.WinPath(p.Path)]))
	}
}

// winDriverPath leaves out the folder that a new version of a driver gets.
func winDriverPath(p string) string {
	low := winSteady(p)
	if i := strings.Index(low, `\driverstore\filerepository\`); i >= 0 {
		return low[:i] + low[strings.LastIndexByte(low, '\\'):]
	}
	return low
}

// winPrograms lists what a task starts, for judging where it is.
func winPrograms(actions []collect.WinAction) string {
	var out []string
	for _, a := range actions {
		if a.Program != "" {
			out = append(out, a.Program)
		}
	}
	return label(strings.Join(out, "\n"))
}

// WindowsMoved reports a change of an item that matters.
func WindowsMoved(was, now Item) bool {
	old, cur, kind := was.Data, now.Data, now.Kind
	differs := func(k string) bool { return old[k] != cur[k] }
	switch kind {
	case KindUnit:
		return differs("exec_hash")
	case KindCron:
		return differs("command_hash") || differs("user") || old["state"] == "disabled" && cur["state"] == ""
	case KindFile:
		return differs("sha256")
	case KindModule:
		return differs("path_hash") || winWorse(old["signer"], cur["signer"])
	case KindUser:
		return old["state"] == "disabled" && cur["state"] == "enabled"
	case KindProcessExe:
		return winWorse(old["signer"], cur["signer"])
	case KindListener:
		return false
	}
	return Changed(was, now)
}

// winWorse reports a file that was signed and is no longer.
func winWorse(old, cur string) bool {
	return strings.HasPrefix(old, "signed by ") && cur != "" && !strings.HasPrefix(cur, "signed by ")
}

// winPorts are those that Windows itself opens to the network.
var winPorts = map[string]bool{"22": true, "123": true, "135": true, "137": true, "138": true, "139": true, "445": true, "500": true, "1900": true, "3702": true,
	"4500": true, "5040": true, "5050": true, "5353": true, "5355": true, "5357": true, "5985": true, "7680": true, "47001": true, "49152 or above": true}

// winCore are parts of Windows so well protected that not even an administrator
// can read where their program is.
var winCore = map[string]bool{"system": true, "services.exe": true, "wininit.exe": true, "lsass.exe": true, "spoolsv.exe": true}

// winLowRisk is LowRisk for these items.
func winLowRisk(it Item) bool {
	d := it.Data
	switch it.Kind {
	case KindListener:
		return loopback(d["addr"]) && !winOdd(d["exe"]) ||
			winPorts[d["port"]] && (d["exe"] == "" && winCore[strings.ToLower(d["process"])] || strings.HasPrefix(checks.WinPath(d["exe"]), `c:\windows\`) && checks.WinInstalled(d["exe"]))
	case KindUser:
		return d["state"] == "disabled"
	case KindCron:
		if checks.WinRisk(d["command"]) != "" {
			return false
		}
		if d["program"] == "" {
			return true // only calls parts of programs
		}
		for _, p := range strings.Split(d["program"], "\n") {
			if !winBuiltIn(p) || checks.WinRunsOthers(p) && !strings.HasPrefix(strings.ToLower(d["source"]), `\microsoft\windows\`) {
				return false
			}
		}
		return true
	case KindUnit:
		if checks.WinPath(d["exec_start"]) == `c:\windows\system32\msiexec.exe /v` {
			return true // Windows' own installer service
		}
		p, _ := checks.WinSplit(checks.WinPath(d["exec_start"]))
		return checks.WinRisk(d["exec_start"]) == "" && winBuiltIn(p) && !checks.WinRunsOthers(p) && (d["library"] == "" || checks.WinInstalled(d["library"]))
	case KindFile:
		p, _ := checks.WinSplit(checks.WinPath(d["content"]))
		return d["content"] != "" && checks.WinRisk(d["content"]) == "" && checks.WinInstalled(p) && !checks.WinRunsOthers(p)
	case KindModule:
		return strings.HasPrefix(d["signer"], "signed by ") && !winOdd(d["path"])
	case KindProcessExe:
		return !winOdd(d["exe"]) && (checks.WinInstalled(d["exe"]) || strings.HasPrefix(d["signer"], "signed by "))
	}
	return false
}

// winOwnProgram reports a program that came with Windows. It starts hundreds of
// them now and then, most of all for its updates, so one that was not seen
// before is no news. Those that run what they are told are.
func winOwnProgram(it Item) bool {
	p := checks.WinPath(it.Data["exe"])
	return it.Kind == KindProcessExe && strings.HasPrefix(it.Data["signer"], "signed by Microsoft ") && checks.WinInstalled(p) && !checks.WinRunsOthers(p) &&
		(strings.HasPrefix(p, `c:\windows\`) || strings.HasPrefix(p, `c:\programdata\microsoft\windows defender\`))
}

func winOdd(p string) bool { return p != "" && checks.WinRisk(`"`+p+`"`) != "" }

// winBuiltIn reports a program in a protected folder, or one named without a
// folder, which Windows looks up in its own.
func winBuiltIn(p string) bool {
	p = strings.Trim(p, `" `)
	return p != "" && !strings.ContainsAny(p, `\/:`) || checks.WinInstalled(p)
}

// winUpdateTask reports the task that Windows Update turns on and off by itself,
// as long as it does what Microsoft made it for.
func winUpdateTask(path, cmd string) bool {
	return strings.EqualFold(path, `\Microsoft\Windows\WindowsUpdate\Scheduled Start`) &&
		strings.EqualFold(cmd, `C:\Windows\system32\sc.exe start wuauserv`)
}

// winFinding words the finding for a new or changed item. f already has its
// check, key and evidence.
func winFinding(it Item, old *Item, f *checks.Finding) {
	d := it.Data
	for _, k := range []string{"from", "command_hash", "exec_hash", "path_hash", "options_hash", "other_hash", "hive", "program"} {
		delete(f.Evidence, k)
	}
	verb, is := "New", "was not in the baseline"
	if old != nil {
		verb, is = "Changed", "is not what it was in the baseline"
		for _, k := range []string{"command", "exec_start", "library", "user", "content", "path", "signer", "state"} {
			if v := old.Data[k]; v != d[k] && v != "" {
				f.Evidence["previous_"+k] = v
			}
		}
	}
	const mark = " If you or your tools did this, mark it as expected."
	quiet := winLowRisk(it)
	switch it.Kind {
	case KindListener:
		f.Technique, f.Severity = "T1571", checks.Medium
		f.Title = fmt.Sprintf("New listening port %s:%s (%s)", d["addr"], d["port"], orUnknown(d["process"]))
		f.Detail = "A program started accepting " + strings.ToUpper(d["proto"]) + " connections on this port, and it was not there when the baseline was taken. " +
			"Attackers open new ports for backdoors and remote access." + mark
		if quiet {
			f.Severity = checks.Low
		}
		if winOdd(d["exe"]) {
			f.Severity = checks.High
			f.Detail += " The program is in a folder where any program can put files, which is a strong warning sign."
		}
	case KindUser:
		f.Severity = checks.High
		switch {
		case d["member_of"] != "":
			f.Technique = "T1098"
			f.Title = d["name"] + " is now an administrator"
			f.Detail = "This account or group was added to the local Administrators group, so it can do anything on this host. Attackers do this with an account they control." + mark
		case old != nil:
			f.Technique = "T1098"
			f.Title = "The account " + d["name"] + " was turned on"
			f.Detail = "This account was disabled in the baseline and can be used now. Attackers turn on accounts such as Guest, because nobody looks at them." + mark
		default:
			f.Technique = "T1136.001"
			f.Title = "New local account " + d["name"]
			f.Detail = "An account that was not in the baseline now exists on this host. Attackers create accounts to get back in later." + mark
			if d["state"] == "disabled" {
				f.Severity = checks.Low
				f.Detail += " It is disabled, so nobody can use it at the moment."
			}
		}
	case KindCron:
		f.Technique, f.Severity = "T1053.005", checks.High
		f.Title = fmt.Sprintf("%s scheduled task %s: %s", verb, d["source"], d["command"])
		f.Detail = "This task " + is + ". It runs as " + d["user"] + ". Attackers add tasks so that their program starts again after a restart or a cleanup." + mark
		if old != nil && old.Data["state"] == "disabled" && d["state"] == "" && old.Data["command_hash"] == d["command_hash"] {
			f.Title = "A scheduled task was turned on: " + d["source"]
		}
		if quiet {
			f.Severity = checks.Low
			f.Detail += " It runs an installed program, as tasks do that software makes for its updates."
		}
	case KindUnit:
		f.Technique, f.Severity = "T1543.003", checks.High
		f.Title = fmt.Sprintf("%s service %s: %s", verb, d["name"], d["exec_start"])
		f.Detail = "This service " + is + ". It runs as " + orUnknownAccount(d["user"]) + ". Attackers add or change services because Windows starts them on its own, with full rights." + mark
		if quiet {
			f.Severity = checks.Medium
			f.Detail += " Its program is in a folder for installed programs."
		}
	case KindSSHKey:
		if old != nil {
			keyFinding(f, it, *old)
			break
		}
		f.Technique, f.Severity = "T1098.004", checks.High
		f.Title = "New SSH key can log in as " + d["user"]
		f.Detail = "A public key was added to " + d["file"] + ". Whoever holds the matching private key can log in as " + d["user"] + " without a password. " +
			"If you did not add this key, treat it as a backdoor."
	case KindFile:
		f.Technique, f.Severity = "T1547.001", checks.High
		what := d["name"]
		if what == "" {
			what = d["path"][strings.LastIndexByte(d["path"], '\\')+1:]
		}
		f.Title = fmt.Sprintf("%s program that starts at logon: %s", verb, what)
		f.Detail = "This entry " + is + ". Windows runs it each time someone logs on. Attackers use such entries to stay on a host, and many ordinary programs add one too." + mark
		if d["content"] != "" && checks.WinRisk(d["content"]) == "" {
			f.Severity = checks.Medium
		}
		if quiet {
			f.Severity = checks.Low
		}
	case KindModule:
		f.Technique, f.Severity = "T1547.006", checks.Low
		f.Title = verb + " driver running: " + d["name"]
		f.Detail = "This driver " + is + ". Drivers have full control of the computer. New hardware, updates and security programs bring them; attackers use them to hide." + mark
		if d["signer"] != "" && !strings.HasPrefix(d["signer"], "signed by ") || winOdd(d["path"]) {
			f.Severity = checks.High
			f.Detail += " It has no valid signature, or lies in an unusual folder."
		}
	case KindProcessExe:
		f.Technique, f.Severity = "T1036", checks.Low
		f.Title = "Program running for the first time: " + d["exe"]
		f.Detail = "This program was not running when the baseline was taken. Many are harmless (a new tool, an update), but malware also shows up this way. Check that you recognize it."
		if old != nil {
			f.Severity = checks.High
			f.Title = "A program lost its signature: " + d["exe"]
			f.Detail = "The file of this program had a valid signature in the baseline and has none now. An update keeps the signature, so somebody may have replaced or changed the file."
		} else if d["signer"] == "not signed" || d["signer"] == "bad signature" {
			f.Severity = checks.Medium
			f.Detail += " Nobody signed it, or its signature is not valid, so Windows cannot tell who made it."
		}
	}
}

func orUnknownAccount(s string) string {
	if s == "" {
		return "an unknown account"
	}
	return s
}

// winQuestion is the triage question for an item.
func winQuestion(it Item) string {
	d := it.Data
	switch it.Kind {
	case KindListener:
		return fmt.Sprintf("Listening port %s:%s (%s). Is this expected on this host?", d["addr"], d["port"], orUnknown(d["process"]))
	case KindUser:
		if d["member_of"] != "" {
			return fmt.Sprintf("%s is an administrator of this host. Should it be?", d["name"])
		}
		return fmt.Sprintf("Account %s (%s). Should this account exist on this host?", d["name"], d["state"])
	case KindCron:
		return fmt.Sprintf("Scheduled task %s runs %s as %s. Is this expected?", d["source"], d["command"], d["user"])
	case KindUnit:
		return fmt.Sprintf("Service %s runs %s as %s. Is this expected?", d["name"], d["exec_start"], orUnknownAccount(d["user"]))
	case KindSSHKey:
		return fmt.Sprintf("SSH key %s may log in as %s (from %s). Do you recognize it?", d["fingerprint"], d["user"], d["file"])
	case KindFile:
		if d["content"] != "" {
			return fmt.Sprintf("%s starts at logon: %s. Is this expected?", d["name"], d["content"])
		}
		return fmt.Sprintf("%s starts at logon. Is this expected?", d["path"])
	case KindModule:
		return fmt.Sprintf("Driver %s (%s) is running. Is it expected on this host?", d["name"], d["path"])
	case KindProcessExe:
		return fmt.Sprintf("Program %s was running. Is it expected on this host?", d["exe"])
	}
	return it.Label + ". Is this expected?"
}
