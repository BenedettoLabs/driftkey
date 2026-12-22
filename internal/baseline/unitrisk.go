package baseline

import (
	"path"
	"regexp"
	"strings"
)

// Groups of systemd sources that were added after release. A scan records
// each group it has covered, so what is in a group is not reported as new the
// first time it is collected.
const (
	GroupDropIn     = "dropin"     // <unit>.d/*.conf
	GroupActivation = "activation" // .socket and .path units
	GroupUserDir    = "userdir"    // /etc/systemd/user, /usr/lib/systemd/user
	GroupGenerator  = "generator"  // programs systemd runs to make units
)

// UnitGroup names the group a unit file belongs to, "" for the service and
// timer files (and init scripts) that were always collected.
func UnitGroup(p string) string {
	switch {
	case strings.Contains(p, "/systemd/system-generators/") || strings.Contains(p, "/systemd/user-generators/"):
		return GroupGenerator
	case strings.HasSuffix(p, ".conf") && strings.HasSuffix(path.Dir(p), ".d"):
		return GroupDropIn
	case strings.HasSuffix(p, ".socket") || strings.HasSuffix(p, ".path"):
		return GroupActivation
	case strings.HasPrefix(p, "/etc/systemd/user/") || packaged(p) && strings.Contains(p, "/systemd/user/"):
		return GroupUserDir
	}
	return ""
}

// packaged reports a unit file in a folder that packages install into.
func packaged(p string) bool {
	return strings.HasPrefix(p, "/usr/lib/systemd/") || strings.HasPrefix(p, "/lib/systemd/")
}

// execEntry finds where one Exec line ends in a unit's "commands" value.
var execEntry = regexp.MustCompile(`; Exec(Start|StartPre|StartPost|Condition|Reload|Stop|StopPost)=`)

func splitCommands(s string) []string {
	var out []string
	for s != "" {
		loc := execEntry.FindStringIndex(s)
		if loc == nil {
			return append(out, s)
		}
		out = append(out, s[:loc[0]])
		s = s[loc[0]+2:]
	}
	return out
}

// program returns the command line of an Exec entry without the "ExecX=" name.
func program(entry string) string {
	if strings.HasPrefix(entry, "Exec") {
		if _, v, ok := strings.Cut(entry, "="); ok {
			return v
		}
	}
	return entry
}

var tmpDir = regexp.MustCompile(`/(tmp|var/tmp|dev/shm)/`)

// firstProgram is the program a command line starts, past systemd's prefixes
// and wrappers such as env and nohup.
func firstProgram(cmd string) string {
	for _, w := range strings.Fields(cmd) {
		w = strings.Trim(strings.TrimLeft(w, "-@:+!|"), `"'`)
		switch path.Base(w) {
		case "env", "nohup", "setsid", "nice":
			continue
		}
		if w == "" || strings.HasPrefix(w, "-") || strings.Contains(w, "=") {
			continue
		}
		return w
	}
	return ""
}

var interpreter = regexp.MustCompile(`^((ba|da|z|a)?sh|(python|perl|ruby|php)[0-9.]*)$`)

// riskyCommand reports a unit command that looks like an attacker's. Packaged
// units often mention temporary folders (to clean them), so a mention counts
// only when the program is in one or a shell is running something there.
func riskyCommand(entry string) bool {
	cmd := program(entry)
	p := firstProgram(cmd)
	if riskyExe(p) || RiskyFileContent(tmpDir.ReplaceAllString(cmd, "/x/")) {
		return true
	}
	return interpreter.MatchString(path.Base(p)) && tmpDir.MatchString(cmd)
}

// unusualProgram reports a program in a place packaged units do not use.
func unusualProgram(entry string) bool {
	p := firstProgram(program(entry))
	if !strings.HasPrefix(p, "/") {
		return false
	}
	if strings.Contains(p, "/.") || strings.HasPrefix(p, "/usr/local/") {
		return true
	}
	return !systemProgram(p) && !strings.HasPrefix(p, "/opt/")
}

// unitCommands lists what a unit's data says it runs that old could not show
// or did not run; with old nil, everything it runs.
func unitCommands(d, old map[string]string) []string {
	seen := map[string]bool{}
	for _, c := range splitCommands(old["commands"]) {
		seen[c] = true
	}
	_, had := old["commands"]
	var out []string
	for _, c := range splitCommands(d["commands"]) {
		// Before all Exec lines were collected, only exec_start was seen.
		if seen[c] || !had && old["exec_start"] != "" && strings.Contains(old["exec_start"], program(c)) {
			continue
		}
		out = append(out, c)
	}
	if d["exec_start"] != "" && d["exec_start"] != old["exec_start"] {
		out = append(out, strings.Split(d["exec_start"], "; ")...)
	}
	return out
}

// RiskyUnit reports a unit that runs a command that looks like an attacker's,
// or a new generator that is not masked. With old, only what is new or was not
// visible before counts.
func RiskyUnit(it Item, old *Item) bool {
	if it.Kind != KindUnit {
		return false
	}
	var before map[string]string
	if old != nil {
		before = old.Data
	}
	if UnitGroup(it.Data["path"]) == GroupGenerator {
		return old == nil && it.Data["link"] != "/dev/null"
	}
	for _, c := range unitCommands(it.Data, before) {
		if riskyCommand(c) {
			return true
		}
	}
	return false
}
