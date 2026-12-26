package baseline

import (
	"path"
	"regexp"
	"slices"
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

// riskyCommand reports a command of a unit or a cron job that looks like an
// attacker's. Ordinary ones often mention temporary folders, to clean them or
// to write a log there, so only running something from one counts.
func riskyCommand(entry string) bool {
	cmd := program(entry)
	return riskyExe(firstProgram(cmd)) || RiskyFileContent(tmpDir.ReplaceAllString(cmd, "/x/")) || runsFromTmp(cmd)
}

var (
	// Where output goes says nothing about what runs.
	outputTo = regexp.MustCompile(`[0-9]*>&[0-9-]|(?:&|[0-9]*)>>?\|?\s*(?:"[^"]*"|'[^']*'|[^\s;|&()<>"']+)`)
	inTmp    = regexp.MustCompile(`^/(tmp|var/tmp|dev/shm)(/|$)`)
	// A program handed to another script, which may well run it.
	tmpScript = regexp.MustCompile(`/(tmp|var/tmp|dev/shm)/(\S*/)?(\.[^/\s]+|[^/\s]+\.(sh|py|pl|rb|php|so))$`)
	shellName = regexp.MustCompile(`^(ba|da|z|a)?sh$`)
	shellCode = regexp.MustCompile(`^-[a-zA-Z]*c$`)
	otherCode = regexp.MustCompile(`^-[a-zA-Z]*[ceErR]$|^--(rcfile|init-file|run|eval)$`)
)

// startsOthers are programs that run the one named after them.
var startsOthers = map[string]bool{"ionice": true, "chronic": true, "time": true, "busybox": true, "stdbuf": true, "doas": true, "xargs": true}

// runsFromTmp reports a command line that runs a program or a script from a
// temporary folder, at any place in a chain of commands.
func runsFromTmp(cmd string) bool {
	cmd = outputTo.ReplaceAllString(cmd, " ")
	cd, before := false, ""
	for _, seg := range segments.Split(cmd, -1) {
		words := strings.Fields(seg)
		for i := range words {
			words[i] = strings.Trim(words[i], `"'`)
		}
		if segmentRunsTmp(words, cmd, before, &cd) {
			return true
		}
		before += seg + " "
	}
	return false
}

// segmentRunsTmp is runsFromTmp for one command of the line. before is what
// comes ahead of it, and cd whether that changed to a temporary folder.
func segmentRunsTmp(words []string, cmd, before string, cd *bool) bool {
	bad := func(w string) bool {
		w = strings.TrimLeft(w, "<")
		if strings.HasPrefix(w, "/") {
			return inTmp.MatchString(path.Clean(w))
		}
		return *cd && w != "" && !strings.ContainsAny(w[:1], "~$-<")
	}
	i, lock := 0, false
	for ; i < len(words); i++ {
		w := strings.TrimLeft(words[i], "-@:+!")
		switch base := path.Base(w); {
		case base == "flock":
			lock = true
		case shellWords[base] || startsOthers[base] || w == "":
		case strings.HasPrefix(words[i], "-") && !strings.HasPrefix(w, "/"):
			if o := words[i]; o == "-u" || o == "-g" || o == "--user" || o == "-w" {
				i++ // its value
			}
		case strings.Contains(w, "=") || w[0] >= '0' && w[0] <= '9':
		case lock:
			lock = false // the lock file, not a program
		default:
			goto found
		}
	}
	return false
found:
	prog, args := strings.TrimLeft(words[i], "-@:+!"), words[i+1:]
	if strings.HasPrefix(prog, "/") && bad(prog) || strings.HasPrefix(prog, "./") && *cd {
		return true
	}
	switch base := path.Base(prog); {
	case base == "cd" || base == "pushd":
		*cd = len(args) > 0 && inTmp.MatchString(path.Clean(args[0]))
		return false
	case prog == "." || prog == "source":
		return len(args) > 0 && bad(args[0])
	case base == "su" || base == "runuser" || base == "find":
		for j, a := range args {
			if a == "-c" || a == "--command" || base == "find" && (strings.HasPrefix(a, "-exec") || strings.HasPrefix(a, "-ok")) {
				return segmentRunsTmp(args[j+1:], cmd, before, cd)
			}
		}
		return false
	case strings.HasPrefix(base, "ld-") || strings.HasPrefix(base, "ld.so"): // the loader runs what it is given
		return slices.ContainsFunc(args, bad)
	case !interpreter.MatchString(base) && base != "node" && base != "nodejs":
		return false
	case shellName.MatchString(base):
		for j, a := range args {
			if shellCode.MatchString(a) { // what follows is a command itself
				return segmentRunsTmp(args[j+1:], cmd, before, cd)
			}
			if !strings.HasPrefix(a, "-") && strings.ContainsAny(a, "/.") {
				break
			}
		}
	}
	for j, a := range args {
		if strings.HasPrefix(a, "-") {
			if otherCode.MatchString(a) {
				return tmpDir.MatchString(cmd)
			}
			if tmpDir.MatchString(a) { // such as -I/tmp/x
				return true
			}
			continue
		}
		if strings.HasPrefix(a, "/") && bad(a) || strings.HasPrefix(a, "</") && bad(a) {
			return true
		}
		// The script: an option's value has no folder or ending, or has a "=".
		if strings.ContainsAny(a, "/.") && !strings.Contains(a, "=") {
			return *cd && bad(a) || slices.ContainsFunc(args[j+1:], tmpScript.MatchString)
		}
	}
	// It reads its commands from what comes before, as in "cat x | sh".
	return len(args) == 0 && tmpDir.MatchString(before) || len(args) == 1 && args[0] == "<" && tmpDir.MatchString(cmd)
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
