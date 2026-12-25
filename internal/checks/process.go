package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

const deletedSuffix = " (deleted)"

var (
	shells = set("sh", "bash", "dash", "zsh", "ksh", "busybox", "ash", "mksh", "csh", "tcsh", "fish")
	// tools are recon and download programs an attacker runs from a shell.
	tools = set("curl", "wget", "nc", "ncat", "socat", "python", "python3", "perl")
	// netTools can carry a reverse shell as well as a shell can.
	netTools = set("nc", "ncat", "socat", "python", "python3", "perl", "php", "ruby", "lua", "luajit", "tclsh")
	// scriptRunners are the net tools that can also be an ordinary service.
	scriptRunners = set("python", "python3", "perl", "php", "ruby", "lua", "luajit", "tclsh")
	// parents are long-running services that should not start shells.
	parents = set("nginx", "apache2", "httpd", "postgres", "postmaster", "mysqld", "mariadbd", "java", "node", "tomcat")
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func isParentService(comm string) bool {
	return parents[comm] || strings.HasPrefix(comm, "php-fpm")
}

// evidence describes a process for a finding.
func evidence(p collect.Process) map[string]string {
	ev := map[string]string{
		"pid":     strconv.Itoa(p.PID),
		"ppid":    strconv.Itoa(p.PPID),
		"user":    p.User,
		"comm":    p.Comm,
		"exe":     p.Exe,
		"cmdline": p.Cmdline,
	}
	if p.Cwd != "" {
		ev["cwd"] = p.Cwd
	}
	containerEvidence(ev, p.In)
	return ev
}

// byPID indexes processes by pid.
func byPID(procs []collect.Process) map[int]collect.Process {
	m := make(map[int]collect.Process, len(procs))
	for _, p := range procs {
		m[p.PID] = p
	}
	return m
}

func trimDeleted(exe string) string { return strings.TrimSuffix(exe, deletedSuffix) }

// exeKey is the stable part of a finding key: the executable path.
func exeKey(id string, p collect.Process) string { return id + ":" + trimDeleted(p.Exe) }

// ---- P1: deleted executable ----

type deletedExe struct{}

func (deletedExe) ID() string        { return "P1" }
func (deletedExe) Technique() string { return "T1070.004" }

func (c deletedExe) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, p := range f.Processes {
		if p.Exe == "" || !strings.HasSuffix(p.Exe, deletedSuffix) {
			continue // kernel threads have no exe
		}
		path := trimDeleted(p.Exe)
		sev := High
		system := underAny(path, "/usr/", "/lib/", "/lib32/", "/lib64/")
		if system {
			sev = Medium
		}
		// A new file at the path is what a package update or a deploy leaves
		// behind, unlike a deleted program, which leaves nothing. Temporary and
		// hidden places stay a strong warning sign.
		tool := developerTool(path)
		if p.Replaced && !underAny(path, "/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:") && (!hasHiddenComponent(path) || tool) {
			sev := Medium
			if system {
				sev = Low
			}
			if tool {
				// Still medium: an attacker can hide in these folders too.
				sev = Medium
			}
			ev := evidence(p)
			ev["replaced"] = "yes"
			out = append(out, Finding{
				CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
				Title: "Program was replaced while still running: " + path,
				Detail: "A newer file is at the program's path, which is what a package upgrade or a deploy leaves until the " +
					"service restarts. Restart it. If nothing was upgraded or deployed, find out who replaced the file.",
				Evidence: ev,
				Key:      exeKey(c.ID(), p),
			})
			continue
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title: "Process is running a program file that has been deleted: " + path,
			Detail: "Attackers often delete their program after starting it so nothing is left on disk to find. " +
				"Package upgrades can cause the same thing for long-running services until they restart, " +
				"so a path under /usr or /lib is usually harmless (medium); anywhere else it is a strong warning sign.",
			Evidence: evidence(p),
			Key:      exeKey(c.ID(), p),
		})
	}
	return out
}

func underAny(path string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// ---- P2: program or script runs from a temporary or hidden location ----

type hiddenLocation struct{}

func (hiddenLocation) ID() string        { return "P2" }
func (hiddenLocation) Technique() string { return "T1105" }

func (c hiddenLocation) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, p := range f.Processes {
		path := trimDeleted(p.Exe)
		why := unusualPlace(path)
		if s, ok := scriptFinding(p, why != ""); ok {
			out = append(out, s)
		}
		if why == "" {
			continue
		}
		sev := High
		detail := "This program lives in " + why + ". Attackers drop downloaded tools there because it needs no special " +
			"permissions and is easy to overlook. Legitimate software rarely runs from these places."
		switch {
		case developerTool(path):
			sev = Low
			detail = "This program lives in a hidden folder that developer tools, browsers for automation and language " +
				"environments use. Check that the account's owner installed it: an attacker can hide in the same place."
		case selfUnpacked(path):
			sev = Medium
			detail = "This program lives in a folder that self-contained apps (AppImage) and 'go run' create in a temporary " +
				"directory. Check that you know the app: an attacker can use the same folder names."
		case userBin(path):
			sev = Medium
			detail = "This program is in a user's own ~/.local/bin, where tools installed without root go. " +
				"Check that the account's owner installed it: attackers use this folder to stay unnoticed."
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title:    "Process is running from an unusual location: " + path,
			Detail:   detail,
			Evidence: evidence(p),
			Key:      exeKey(c.ID(), p),
		})
	}
	return out
}

// tempPlaces are the folders that any user, or for /run/user the account
// itself, can write to and that are emptied at a restart or after a while.
var tempPlaces = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"}

// unusualPlace says in words why a program or script should not run from
// path, "" when nothing is wrong with it.
func unusualPlace(path string) string {
	switch {
	case underAny(path, "/run/user/"):
		return "the temporary directory of a logged-in user"
	case underAny(path, tempPlaces...):
		return "a temporary directory that any user can write to"
	case hasHiddenComponent(path):
		return "a hidden (dot-prefixed) file or folder"
	}
	return ""
}

// belowHome gives the part of a path below a user's home folder.
func belowHome(path string) (rest string, ok bool) {
	if rest, ok = strings.CutPrefix(path, "/root/"); ok {
		return rest, true
	}
	if rest, ok = strings.CutPrefix(path, "/home/"); ok {
		_, rest, ok = strings.Cut(rest, "/")
	}
	return rest, ok
}

// toolFolders are the hidden folders in a home folder where common developer
// tools keep their programs.
var toolFolders = []string{
	".vscode-server/", ".cursor-server/", ".nvm/versions/", ".cargo/bin/", ".rustup/toolchains/",
	".pyenv/versions/", ".rbenv/versions/", ".sdkman/candidates/", ".volta/", ".bun/bin/", ".deno/bin/",
	".cache/puppeteer/", ".cache/ms-playwright/", ".local/share/uv/python/", ".local/share/pnpm/",
	".local/share/pipx/", ".asdf/installs/", ".ghcup/", ".vscode/extensions/",
}

// selfUnpacked reports a program in the temporary folder that an AppImage
// mounts (/tmp/.mount_XXXXXX) or that "go run" builds into (/tmp/go-build...).
func selfUnpacked(path string) bool {
	rest, ok := strings.CutPrefix(path, "/tmp/")
	if !ok {
		return false
	}
	first, after, _ := strings.Cut(rest, "/")
	if hasHiddenComponent(after) || strings.Contains(path, "/../") {
		return false
	}
	if tail, ok := strings.CutPrefix(first, ".mount_"); ok {
		// The app's name (up to six letters) and six random characters.
		return len(tail) >= 6 && len(tail) <= 12 && strings.Trim(tail, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == ""
	}
	n, ok := strings.CutPrefix(first, "go-build")
	return ok && n != "" && strings.Trim(n, "0123456789") == ""
}

// userBin reports a program in a user's ~/.local/bin.
func userBin(path string) bool {
	rest, ok := belowHome(path)
	after, found := strings.CutPrefix(rest, ".local/bin/")
	return ok && found && !hasHiddenComponent(after) && !strings.Contains(path, "/../")
}

// developerTool reports a program in one of a user's developer tool folders,
// or in a virtual environment's own bin folder (which container images use).
func developerTool(path string) bool {
	if strings.Contains(path, "/.venv/bin/") && !strings.Contains(path, "/../") &&
		!underAny(path, tempPlaces...) && !hasHiddenComponent(path[:strings.Index(path, "/.venv/bin/")]) {
		return true
	}
	rest, ok := belowHome(path)
	if !ok || strings.Contains(path, "/../") {
		return false
	}
	for _, d := range toolFolders {
		if after, found := strings.CutPrefix(rest, d); found && !hasHiddenComponent(after) {
			return true
		}
	}
	return false
}

func hasHiddenComponent(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			return true
		}
	}
	return false
}

// ---- P3: shell or tool spawned by a network service ----

type suspiciousParent struct{}

func (suspiciousParent) ID() string        { return "P3" }
func (suspiciousParent) Technique() string { return "T1505.003" }

func (c suspiciousParent) Run(f collect.Facts) []Finding {
	procs := byPID(f.Processes)
	var out []Finding
	for _, p := range f.Processes {
		id := identify(p)
		name := id.name()
		if name == "" {
			continue
		}
		par, ok := procs[p.PPID]
		if !ok || par.PID == p.PID {
			continue
		}
		service := serviceOf(par)
		if service == "" {
			continue
		}
		sev := childSeverity(p, id, startsShellsOften(par))
		ev := evidence(p)
		ev["parent_pid"] = strconv.Itoa(par.PID)
		ev["parent_comm"] = par.Comm
		ev["parent_exe"] = par.Exe
		ev["parent_cmdline"] = par.Cmdline
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title: service + " started " + id.display(p) + ": " + short(p.Cmdline),
			Detail: "A web, application or database server does not normally launch a command shell or download tool. " +
				"When it does, it can mean an attacker is using a planted web shell or an exploited bug to run commands. " +
				"Many applications do this on purpose (mail, document converters, builds, a database archive command), so a plain " +
				"command is rated lower than a download, a network tool, a look around the machine or an interactive shell. " +
				"Check whether it is expected.",
			Evidence: ev,
			Key:      "P3:" + service + ">" + name + ":" + commandKey(p.Cmdline),
		})
	}
	return out
}

// runtimes are application runtimes that start shells all the time, for
// builds, converters and mail.
var runtimes = set("java", "node", "tomcat")

// shellSeverity rates a shell that a service started. An interactive shell,
// or a command with a pattern attackers use (a download, a network tool, a
// decoder, a look around the machine), is high. An ordinary command is
// medium, and low when an application runtime started it and all of the
// command could be read.
func shellSeverity(cmdline string, runtime bool) Severity {
	fields := strings.Fields(cmdline)
	command := false
	for _, f := range fields[min(1, len(fields)):] {
		if f == "-c" || f == "-lc" || f == "-ec" {
			command = true
			break
		}
	}
	if !command || attackerCommand(cmdline) {
		return High
	}
	if runtime && !wasCut(cmdline) {
		return Low
	}
	return Medium
}

// attackerWords are programs, and attackerPatterns text, that a command
// started by a web shell or an exploit typically contains.
var (
	attackerWords = set("curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "mkfifo", "base64",
		"id", "whoami", "uname", "ifconfig", "certutil")
	attackerPatterns = []string{"/dev/tcp/", "/dev/udp/", "bash -i", "sh -i", "/tmp/", "/var/tmp/", "/dev/shm/",
		"/etc/passwd", "/etc/shadow", "| sh", "|sh", "| bash", "|bash", ".ssh/", "chmod +x", "chmod 7", "eval ",
		"python -c", "python3 -c", "perl -e", "ruby -e", "php -r"}
)

func attackerCommand(cmdline string) bool {
	s := strings.ToLower(cmdline)
	for _, p := range attackerPatterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	}) {
		if attackerWords[w] {
			return true
		}
	}
	return false
}

// commandKey is a command line in a finding key. A long one is cut, so a hash
// of all of it is added: the same start with another end is another command.
func commandKey(s string) string {
	k := short(s)
	if k == s {
		return k
	}
	sum := sha256.Sum256([]byte(s))
	return k + "#" + hex.EncodeToString(sum[:8])
}

// short trims a command line for titles.
func short(s string) string {
	if r := []rune(s); len(r) > 100 {
		return string(r[:100]) + "..."
	}
	return s
}

// ---- P4: process pretending to be a kernel thread ----

type fakeKernelThread struct{}

func (fakeKernelThread) ID() string        { return "P4" }
func (fakeKernelThread) Technique() string { return "T1036.004" }

func (c fakeKernelThread) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, p := range f.Processes {
		if p.Exe == "" || !looksLikeKernelThread(p.Cmdline) {
			continue // real kernel threads have no executable
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title: "Program disguised as a kernel thread: " + short(p.Cmdline),
			Detail: "Kernel threads are shown in square brackets, like [kworker/0:1], and have no program file. " +
				"This process uses a bracketed name but is backed by a real program (" + trimDeleted(p.Exe) + "), " +
				"a trick malware uses to blend into the process list.",
			Evidence: evidence(p),
			Key:      exeKey(c.ID(), p),
		})
	}
	return out
}

// looksLikeKernelThread reports whether the command line is a bracketed name
// ("[kworker/0:2]"), either as a whole or as its first space-separated token.
func looksLikeKernelThread(cmdline string) bool {
	cmdline = strings.TrimSpace(cmdline)
	if bracketed(cmdline) {
		return true
	}
	first, _, _ := strings.Cut(cmdline, " ")
	return bracketed(first)
}

func bracketed(s string) bool {
	return len(s) >= 2 && strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")
}

// ---- P5: reverse shell ----

type reverseShell struct{}

func (reverseShell) ID() string        { return "P5" }
func (reverseShell) Technique() string { return "T1059.004" }

func (c reverseShell) Run(f collect.Facts) []Finding {
	var out []Finding
	held, systemd := tcpSockets(f.Sockets), systemdPorts(f.Sockets)
	for _, p := range f.Processes {
		id := identify(p)
		name := id.name()
		if name == "" && !id.applet {
			continue
		}
		fd := ""
		switch {
		case isSocket(p.FD0):
			fd = "0"
		case isSocket(p.FD1):
			fd = "1"
		default:
			continue
		}
		ev := evidence(p)
		ev["fd0"], ev["fd1"] = p.FD0, p.FD1
		severity := Critical
		shown := id.display(p)
		if id.applet {
			name, shown = "busybox", "busybox (shown as "+short(p.Comm)+")"
			if busyboxServers[p.Comm] && busyboxApplet(p.Cmdline) == p.Comm {
				severity = Medium
			}
		}
		key := "P5:" + name
		if s, ok := held[p.PID]; ok {
			ev["connection"] = connString(s)
			key += ":" + s.PeerAddr + ":" + strconv.Itoa(s.PeerPort)
			if socketService(p, id, s, systemd) {
				// The other end chose the port, so keying on it would raise
				// a new alert for every connection to the same service.
				severity, key = Low, "P5:service:"+name+":"+strconv.Itoa(s.LocalPort)
				ev["port"] = strconv.Itoa(s.LocalPort)
			}
		}
		title := "Possible reverse shell: " + shown + " has its input or output on a network socket (fd " + fd + ")"
		detail := "A command shell whose input and output are wired to a network connection lets whoever is on the other end " +
			"type commands on this machine. This is the classic reverse shell. Look at the connection and decide quickly " +
			"whether you started it yourself."
		if severity == Low {
			title = "Script answering connections for systemd: " + shown + " on port " + ev["port"]
			detail = "systemd accepts connections on this port and starts this script to answer each one, so its input and " +
				"output are the connection. That is how socket-activated services work. Check that you know the service and the script."
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: severity,
			Title:    title,
			Detail:   detail,
			Evidence: ev,
			Key:      key,
		})
	}
	return out
}

// socketService reports whether p is a script that systemd started to answer a
// connection to a port systemd itself listens on (a socket unit with
// Accept=yes). Only script languages count: a shell or a tool like nc never
// does, and neither does code given on the command line, which is what a bind
// shell looks like. Nor does a name that is neither the language's nor the
// script's, or a port that the process or anything else but systemd listens on.
func socketService(p collect.Process, id program, conn collect.Socket, systemd map[protoPort]bool) bool {
	if p.PPID != 1 || !scriptRunners[id.name()] || p.Exe != "" && !scriptRunners[id.byFile] || conn.State != "ESTAB" || !heldBySystemd(conn) {
		return false
	}
	if _, _, ok := ownScript(p, id.name()); id.byName == "" && !ok {
		return false
	}
	args := strings.Fields(p.Cmdline)
	if len(args) < 2 || !strings.HasPrefix(args[1], "/") || underAny(args[1], "/tmp/", "/var/tmp/", "/dev/shm/", "/dev/", "/proc/") || hasHiddenComponent(args[1]) {
		return false
	}
	return systemd[protoPort{conn.Proto, conn.LocalPort}]
}

type protoPort struct {
	proto string
	port  int
}

// systemdPorts are the ports systemd itself listens on.
func systemdPorts(socks []collect.Socket) map[protoPort]bool {
	out := map[protoPort]bool{}
	for _, s := range socks {
		if s.State == "LISTEN" && heldBySystemd(s) {
			out[protoPort{s.Proto, s.LocalPort}] = true
		}
	}
	return out
}

func heldBySystemd(s collect.Socket) bool {
	for _, p := range s.Procs {
		if p.PID == 1 && p.Name == "systemd" {
			return true
		}
	}
	return false
}

func isSocket(fd string) bool { return strings.HasPrefix(fd, "socket:[") }

// tcpSockets finds the TCP socket each process holds, preferring an
// established connection over a listener.
func tcpSockets(socks []collect.Socket) map[int]collect.Socket {
	out := map[int]collect.Socket{}
	for _, s := range socks {
		if s.Proto != "tcp" {
			continue
		}
		for _, p := range s.Procs {
			if best, found := out[p.PID]; !found || s.State == "ESTAB" && best.State != "ESTAB" {
				out[p.PID] = s
			}
		}
	}
	return out
}

func connString(s collect.Socket) string {
	return s.LocalAddr + ":" + strconv.Itoa(s.LocalPort) + " -> " + s.PeerAddr + ":" + strconv.Itoa(s.PeerPort) + " (" + s.State + ")"
}
