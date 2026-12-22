package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// A process can change the name it shows (comm) and its command line at any
// time, but not the path of its program file. Checks that look for a kind of
// program therefore accept either: the name, which also covers scans without
// root that cannot see the path, or the program file.

// interpreters are script languages besides Python and Perl. Unlike those, a
// service often starts them for ordinary work, so P3 looks at how they run.
var interpreters = set("php", "ruby", "lua", "luajit", "tclsh")

// otherNames are the names some systems install a program under.
var otherNames = map[string]string{
	"nc.openbsd": "nc", "nc.traditional": "nc", "netcat": "nc",
	"rbash": "bash", "bash-static": "bash", "zsh-static": "zsh", "busybox.static": "busybox", "busybox-static": "busybox",
	"nodejs": "node",
}

// versioned are the programs that are often installed with a version in the
// name, such as python3.11, perl5.36.0, lua5.4 or ksh93.
var versioned = []string{"python3", "python", "perl", "php", "ruby", "luajit", "lua", "tclsh", "bash", "zsh", "ksh", "dash", "busybox", "socat", "ncat"}

var versionRe = regexp.MustCompile(`^[-.]?[0-9][0-9A-Za-z._-]*$`)

// programName gives the plain name of a shell or network tool from a process
// name or a file name, "" for any other program.
func programName(s string) string {
	if o, ok := otherNames[s]; ok {
		s = o
	}
	if shells[s] || tools[s] || netTools[s] {
		return s
	}
	for _, v := range versioned {
		rest, ok := strings.CutPrefix(s, v)
		if !ok {
			continue
		}
		if v == "python3" {
			rest = strings.TrimPrefix(rest, ".")
		}
		if versionRe.MatchString(rest) {
			return v
		}
	}
	return ""
}

// program is what a process is, by its two sources.
type program struct {
	byName string // from comm
	byFile string // from the program file
	// applet says the file is BusyBox, one file that is many programs, and
	// that neither the name nor the command line says which shell or tool.
	applet bool
}

func identify(p collect.Process) program {
	id := program{byName: programName(p.Comm)}
	if p.Exe != "" {
		id.byFile = programName(path.Base(trimDeleted(p.Exe)))
	}
	if id.byFile == "busybox" && id.byName != "busybox" {
		id.byFile = id.byName
		if id.byFile == "" {
			id.byFile = programName(busyboxApplet(p.Cmdline))
		}
		id.applet = id.byFile == ""
	}
	return id
}

// name prefers the shown name, so findings of programs that do not hide keep
// their key.
func (id program) name() string {
	if id.byName != "" {
		return id.byName
	}
	return id.byFile
}

// display names a process in a title and shows a name that does not fit.
func (id program) display(p collect.Process) string {
	if id.byName != "" || p.Comm == "" {
		return id.name()
	}
	return id.name() + " (shown as " + short(p.Comm) + ")"
}

// busyboxApplet is the program a BusyBox command line asks for.
func busyboxApplet(cmdline string) string {
	f := strings.Fields(cmdline)
	if len(f) == 0 {
		return ""
	}
	name := strings.TrimPrefix(path.Base(f[0]), "-")
	if programName(name) == "busybox" && len(f) > 1 {
		name = path.Base(f[1])
	}
	return name
}

// busyboxServers are BusyBox programs that inetd starts with the connection
// as their input and output.
var busyboxServers = set("httpd", "ftpd", "tftpd", "telnetd", "fakeidentd")

// serviceOf names the network service a process is, "" when it is none.
func serviceOf(p collect.Process) string {
	if isParentService(p.Comm) {
		return p.Comm
	}
	return serviceFile(p)
}

func serviceFile(p collect.Process) string {
	base := path.Base(trimDeleted(p.Exe))
	if o, ok := otherNames[base]; ok {
		base = o
	}
	if isParentService(base) {
		return base
	}
	return ""
}

// startsShellsOften reports an application runtime. A program file that is
// known to be something else outweighs the shown name.
func startsShellsOften(p collect.Process) bool {
	if f := serviceFile(p); f != "" {
		return runtimes[f]
	}
	return runtimes[p.Comm] && identify(p).byFile == ""
}

// ownScript finds the script an interpreter or shell runs when the system
// started it from the script file itself: the process then shows the script's
// name instead of the interpreter's. ok is false for any other name.
func ownScript(p collect.Process, program string) (script, args string, ok bool) {
	script, args = scriptOf(p.Cmdline, program)
	if script == "" {
		return "", "", false
	}
	name := path.Base(script)
	if len(name) > 15 { // the kernel's limit
		name = name[:15]
	}
	if name != p.Comm {
		return "", "", false
	}
	if !strings.HasPrefix(script, "/") {
		script = path.Join(p.Cwd, script)
	}
	return script, args, true
}

// inlineCode are the options that give code on the command line.
var inlineCode = map[string]string{"python": "c", "python3": "c", "perl": "eE", "ruby": "e", "lua": "e", "luajit": "e", "php": "rRBE"}

// scriptOf is the script file on the command line of a shell or interpreter
// and what follows it. It is empty for code given on the command line.
func scriptOf(cmdline, program string) (script, args string) {
	inline, ok := inlineCode[program]
	if !ok {
		inline = "c" // shells
	}
	f := strings.Fields(cmdline)
	for i := 1; i < len(f); i++ {
		if !strings.HasPrefix(f[i], "-") {
			return f[i], strings.Join(f[i+1:], " ")
		}
		if f[i] == "-" || !strings.HasPrefix(f[i], "--") && strings.ContainsAny(f[i], inline) {
			return "", ""
		}
		if program == "php" && (f[i] == "-c" || f[i] == "-d") {
			i++ // a settings file or a setting
		}
	}
	return "", ""
}

// childSeverity rates a shell or tool that a service started.
func childSeverity(p collect.Process, id program, runtime bool) Severity {
	name := id.name()
	if id.byName != "" && id.byFile != "" && id.byName != id.byFile && !(shells[id.byName] && shells[id.byFile]) &&
		!(strings.HasPrefix(id.byName, "python") && strings.HasPrefix(id.byFile, "python")) {
		return High // a shell that says it is something else, or the reverse
	}
	if id.byName == "" {
		// Seen by its file only: a script started by its own path, or a
		// program that hides its name.
		script, args, ok := ownScript(p, name)
		if !ok {
			return High
		}
		return scriptSeverity(script, args, runtime)
	}
	switch {
	case tools[name]:
		return High
	case shells[name]:
		return shellSeverity(p.Cmdline, runtime)
	}
	script, args := scriptOf(p.Cmdline, name)
	if script == "" {
		return High
	}
	return scriptSeverity(script, args, runtime)
}

func scriptSeverity(script, args string, runtime bool) Severity {
	if underAny(script, "/tmp/", "/var/tmp/", "/dev/", "/proc/") || hasHiddenComponent(script) && !developerTool(script) || attackerCommand(args) {
		return High
	}
	if runtime && !wasCut(args) {
		return Low
	}
	return Medium
}

// wasCut reports a command line that was too long to read in full.
func wasCut(cmdline string) bool { return strings.Contains(cmdline, " [cut, sha256 ") }
