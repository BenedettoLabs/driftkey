package checks

import (
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

const deletedSuffix = " (deleted)"

var (
	shells = set("sh", "bash", "dash", "zsh", "ksh", "busybox")
	// tools are recon and download programs an attacker runs from a shell.
	tools = set("curl", "wget", "nc", "ncat", "socat", "python", "python3", "perl")
	// netTools can carry a reverse shell as well as a shell can.
	netTools = set("nc", "ncat", "socat", "python", "python3", "perl")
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
		// A new file in a system folder, which only root can write, is what
		// a package update leaves behind.
		if system && p.Replaced {
			ev := evidence(p)
			ev["replaced"] = "yes"
			out = append(out, Finding{
				CheckID: c.ID(), Technique: c.Technique(), Severity: Low,
				Title: "Program was replaced while still running: " + path,
				Detail: "A newer file is at the program's path, which is what a package upgrade leaves until the service " +
					"restarts. Restart it. If nothing was upgraded, find out who replaced the file: it takes root.",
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

// ---- P2: runs from a world-writable or hidden location ----

type hiddenLocation struct{}

func (hiddenLocation) ID() string        { return "P2" }
func (hiddenLocation) Technique() string { return "T1105" }

func (c hiddenLocation) Run(f collect.Facts) []Finding {
	var out []Finding
	for _, p := range f.Processes {
		path := trimDeleted(p.Exe)
		if path == "" {
			continue
		}
		var why string
		switch {
		case underAny(path, "/tmp/", "/var/tmp/", "/dev/shm/"):
			why = "a temporary directory that any user can write to"
		case hasHiddenComponent(path):
			why = "a hidden (dot-prefixed) file or folder"
		default:
			continue
		}
		sev := High
		detail := "This program lives in " + why + ". Attackers drop downloaded tools there because it needs no special " +
			"permissions and is easy to overlook. Legitimate software rarely runs from these places."
		if developerTool(path) {
			sev = Low
			detail = "This program lives in a hidden folder that developer tools such as editors and version managers use. " +
				"Check that the account's owner installed it: an attacker can hide in the same place."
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

// toolFolders are the hidden folders in a home folder where common developer
// tools keep their programs.
var toolFolders = []string{
	".vscode-server/", ".cursor-server/", ".nvm/versions/", ".cargo/bin/", ".rustup/toolchains/",
	".pyenv/versions/", ".rbenv/versions/", ".sdkman/candidates/", ".volta/", ".bun/bin/", ".deno/bin/",
}

// developerTool reports a program in one of a user's developer tool folders.
func developerTool(path string) bool {
	rest, ok := strings.CutPrefix(path, "/root/")
	if !ok {
		var home string
		if home, ok = strings.CutPrefix(path, "/home/"); ok {
			_, rest, ok = strings.Cut(home, "/")
		}
	}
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
		if !shells[p.Comm] && !tools[p.Comm] {
			continue
		}
		par, ok := procs[p.PPID]
		if !ok || par.PID == p.PID || !isParentService(par.Comm) {
			continue
		}
		ev := evidence(p)
		ev["parent_pid"] = strconv.Itoa(par.PID)
		ev["parent_comm"] = par.Comm
		ev["parent_exe"] = par.Exe
		ev["parent_cmdline"] = par.Cmdline
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title: par.Comm + " started " + p.Comm + ": " + short(p.Cmdline),
			Detail: "A web, application or database server does not normally launch a command shell or download tool. " +
				"When it does, it often means an attacker is using a planted web shell or an exploited bug to run commands. " +
				"A few applications do this on purpose (for example a database archive command), so check whether it is expected.",
			Evidence: ev,
			Key:      "P3:" + par.Comm + ">" + p.Comm + ":" + short(p.Cmdline),
		})
	}
	return out
}

// short trims a command line for titles and keys.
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
	for _, p := range f.Processes {
		if !shells[p.Comm] && !netTools[p.Comm] {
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
		key := "P5:" + p.Comm
		if s, ok := tcpSocketOf(f.Sockets, p.PID); ok {
			ev["connection"] = connString(s)
			key += ":" + s.PeerAddr + ":" + strconv.Itoa(s.PeerPort)
		}
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: Critical,
			Title: "Possible reverse shell: " + p.Comm + " has its input or output on a network socket (fd " + fd + ")",
			Detail: "A command shell whose input and output are wired to a network connection lets whoever is on the other end " +
				"type commands on this machine. This is the classic reverse shell. Look at the connection and decide quickly " +
				"whether you started it yourself.",
			Evidence: ev,
			Key:      key,
		})
	}
	return out
}

func isSocket(fd string) bool { return strings.HasPrefix(fd, "socket:[") }

// tcpSocketOf finds the TCP socket held by pid, preferring an established
// connection over a listener.
func tcpSocketOf(socks []collect.Socket, pid int) (collect.Socket, bool) {
	var best collect.Socket
	found := false
	for _, s := range socks {
		if s.Proto != "tcp" {
			continue
		}
		for _, sp := range s.Procs {
			if sp.PID != pid {
				continue
			}
			if !found || (s.State == "ESTAB" && best.State != "ESTAB") {
				best, found = s, true
			}
		}
	}
	return best, found
}

func connString(s collect.Socket) string {
	return s.LocalAddr + ":" + strconv.Itoa(s.LocalPort) + " -> " + s.PeerAddr + ":" + strconv.Itoa(s.PeerPort) + " (" + s.State + ")"
}
