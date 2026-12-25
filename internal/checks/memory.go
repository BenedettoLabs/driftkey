package checks

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// debuggers are programs people attach to a running process on purpose.
var debuggers = set("gdb", "gdbserver", "gdb-multiarch", "strace", "ltrace", "lldb", "lldb-server", "perf",
	"rr", "valgrind", "dlv", "py-spy", "rbspy")

// credentialPrograms handle passwords and keys. A debugger attached to one
// is how they are stolen.
var credentialPrograms = set("sshd", "sshd-session", "sudo", "su", "login", "passwd", "doas", "ssh-agent", "gpg-agent",
	"gnome-keyring-d")

// ---- P6: a debugger is attached to a process ----

type tracedProcess struct{}

func (tracedProcess) ID() string        { return "P6" }
func (tracedProcess) Technique() string { return "T1055.008" }

func (c tracedProcess) Run(f collect.Facts) []Finding {
	procs := byPID(f.Processes)
	var out []Finding
	for _, a := range f.ProcMem {
		if a.Kind != "traced" {
			continue
		}
		p, ok := procs[a.PID]
		if !ok {
			p = collect.Process{PID: a.PID, Comm: "process " + strconv.Itoa(a.PID)}
		}
		tracer := a.Value
		if tracer == "" {
			tracer = "an unknown program"
		}
		sev := Medium
		switch {
		case credentialPrograms[p.Comm]:
			sev = High
		case debuggers[a.Value]:
			sev = Low
		}
		ev := evidence(p)
		ev["tracer_pid"], ev["tracer"] = a.Flags, tracer
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title: p.Comm + " has a debugger attached: " + tracer,
			Detail: "Another program is attached to this process the way a debugger is, which lets it read and change the process's memory. " +
				"Developers do this on purpose with tools such as gdb and strace (rated low). Attackers use the same feature to inject code into a " +
				"trusted program or to read passwords out of one, especially sshd and sudo (rated high).",
			Evidence: ev,
			Key:      "P6:" + exeOrComm(p) + ">" + tracer,
		})
	}
	return out
}

func exeOrComm(p collect.Process) string {
	if e := trimDeleted(p.Exe); e != "" {
		return e
	}
	return p.Comm
}

// ---- P7: a library from an odd place is loaded ----

type oddLibrary struct{}

func (oddLibrary) ID() string        { return "P7" }
func (oddLibrary) Technique() string { return "T1055.001" }

// loaderRuntimes unpack or generate libraries as a normal part of running:
// language runtimes, browsers and the programs built on them.
var loaderRuntimes = set("java", "node", "ruby", "dotnet", "chrome", "chromium", "firefox", "electron", "code", "deno", "bun")

func isRuntime(comm string) bool {
	if loaderRuntimes[comm] {
		return true
	}
	for _, p := range []string{"python", "php", "ruby", "chrome", "firefox", "java"} {
		if strings.HasPrefix(comm, p) {
			return true
		}
	}
	return false
}

// unpackedLibrary reports a library that a self-contained program unpacked
// itself: PyInstaller (/tmp/_MEIxxxxxx), AppImage and go run folders, and .NET
// single-file apps (a .net folder in /tmp or a home folder).
func unpackedLibrary(path string) bool {
	return strings.HasPrefix(path, "/tmp/_MEI") || strings.HasPrefix(path, "/tmp/.net/") || selfUnpacked(path) || dotnetBundle(path)
}

// dotnetBundle reports a path in the folder where .NET single-file apps
// extract themselves, ~/.net.
func dotnetBundle(path string) bool {
	rest, ok := strings.CutPrefix(path, "/root/")
	if !ok {
		var home string
		if home, ok = strings.CutPrefix(path, "/home/"); ok {
			_, rest, ok = strings.Cut(home, "/")
		}
	}
	return ok && strings.HasPrefix(rest, ".net/") && !strings.Contains(path, "/../")
}

// benignMemfd reports the memory files that Java's code cache and other JIT
// compilers map as executable under any program name.
func benignMemfd(path string) bool {
	path = trimDeleted(path)
	for _, n := range []string{"/memfd:doublemapper", "/memfd:JITCode", "/memfd:jit"} {
		if path == n || strings.HasPrefix(path, n+":") {
			return true
		}
	}
	return false
}

// ffiMemfd reports the memory file in which libffi keeps its generated calls.
// Python and Ruby programs map it under whatever name they run as, so the
// program file decides, not the name.
func ffiMemfd(exe, path string) bool {
	return trimDeleted(path) == "/memfd:libffi" && underAny(exe, "/usr/bin/", "/usr/libexec/") &&
		!strings.HasSuffix(exe, deletedSuffix) && ffiRuntime.MatchString(exe[strings.LastIndex(exe, "/")+1:])
}

var ffiRuntime = regexp.MustCompile(`^(python|platform-python|ruby)[0-9.]*$`)

func inHome(path string) bool {
	return strings.HasPrefix(path, "/home/") || strings.HasPrefix(path, "/root/")
}

func inDotVenv(path string) bool {
	i := strings.Index(path, "/.venv/")
	return i >= 0 && !strings.Contains(path, "/../") && !underAny(path, "/tmp/", "/var/tmp/", "/dev/shm/") &&
		!hasHiddenComponent(path[:i])
}

// librarySeverity rates one loaded library. flags are the script's flags.
func librarySeverity(comm, path, flags string) Severity {
	has := func(f string) bool {
		for _, x := range strings.Split(flags, ",") {
			if x == f {
				return true
			}
		}
		return false
	}
	switch {
	case has("memfd"):
		if isRuntime(comm) || benignMemfd(path) {
			return Low
		}
		return High
	case has("temp"):
		if isRuntime(comm) || unpackedLibrary(path) {
			return Low
		}
		return High
	case has("hidden"):
		switch {
		case developerTool(path) || inDotVenv(path) || dotnetBundle(path):
			return Low
		case inHome(path):
			return Medium
		}
		return High
	}
	return Medium // deleted outside the system folders, as after a deploy
}

var digitRun = regexp.MustCompile(`[0-9]+`)

func (c oddLibrary) Run(f collect.Facts) []Finding {
	procs := byPID(f.Processes)
	byProc := map[int][]collect.ProcAnomaly{}
	for _, a := range f.ProcMem {
		if a.Kind == "library" {
			byProc[a.PID] = append(byProc[a.PID], a)
		}
	}
	pids := make([]int, 0, len(byProc))
	for pid := range byProc {
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	var out []Finding
	for _, pid := range pids {
		p, ok := procs[pid]
		if !ok {
			p = collect.Process{PID: pid, Comm: "process " + strconv.Itoa(pid)}
		}
		var (
			worst     Severity
			worstPath string
			worstFlag string
			listed    []string
		)
		for _, a := range byProc[pid] {
			path := trimDeleted(a.Value)
			sev := librarySeverity(p.Comm, path, a.Flags)
			if ffiMemfd(p.Exe, path) {
				sev = Low
			}
			if worstPath == "" || sev.Rank() > worst.Rank() {
				worst, worstPath, worstFlag = sev, path, a.Flags
			}
			if len(listed) < 8 {
				listed = append(listed, path+" ["+a.Flags+"]")
			}
		}
		title := "Program has loaded a library from an unusual place: " + worstPath
		if n := len(byProc[pid]); n > 1 {
			title += " (and " + strconv.Itoa(n-1) + " more)"
		}
		ev := evidence(p)
		ev["library"], ev["flags"], ev["libraries"] = worstPath, worstFlag, strings.Join(listed, " | ")
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: worst, Title: title,
			Detail: "A running program has code loaded from a file that was deleted, from a temporary or hidden folder, or from memory. " +
				"Attackers load a library into a trusted program this way so their code runs under its name, and delete the file afterwards. " +
				"Java, Node and similar programs unpack their own libraries into temporary folders, and a deploy can replace a library " +
				"under a running program, so check whether the program is expected to do this.",
			Evidence: ev,
			Key:      "P7:" + exeOrComm(p) + ":" + digitRun.ReplaceAllString(worstPath, "#"),
		})
	}
	return out
}

// ---- P8: a library is forced into one process by its own environment ----

type procPreload struct{}

func (procPreload) ID() string        { return "P8" }
func (procPreload) Technique() string { return "T1574.006" }

// preloadSystemDirs are where the system's own libraries are.
var preloadSystemDirs = []string{"/usr/lib/", "/lib/", "/usr/lib64/", "/lib64/", "/usr/local/lib/", "/opt/"}

// knownPreloads are memory allocators, test helpers and similar libraries
// that people preload on purpose.
var knownPreloads = []string{"libjemalloc", "libtcmalloc", "libmimalloc", "libfaketime", "libeatmydata", "libasan", "libtsan",
	"libubsan", "libgtk3-nocsd", "libfakeroot", "libhugetlbfs", "libnss_wrapper", "libsocket_wrapper", "libresolv_wrapper",
	"libuid_wrapper", "libvma", "libonload", "libmemkind", "libgoogle-perftools"}

func preloadSeverity(lib string) Severity {
	base := lib[strings.LastIndex(lib, "/")+1:]
	known := false
	for _, k := range knownPreloads {
		if strings.HasPrefix(base, k) {
			known = true
		}
	}
	switch {
	case !strings.HasPrefix(lib, "/"):
		if known {
			return Low
		}
		return Medium // a bare name is looked up in the library path
	case underAny(lib, "/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:") || strings.Contains(lib, "/../"):
		return High
	case developerTool(lib) || inDotVenv(lib):
		return Medium
	case hasHiddenComponent(lib) || inHome(lib):
		return High
	case underAny(lib, preloadSystemDirs...):
		if known {
			return Low
		}
		return Medium
	}
	return High
}

func (c procPreload) Run(f collect.Facts) []Finding {
	procs := byPID(f.Processes)
	var out []Finding
	for _, a := range f.ProcMem {
		if a.Kind != "preload" || strings.TrimSpace(a.Value) == "" {
			continue
		}
		p, ok := procs[a.PID]
		if !ok {
			p = collect.Process{PID: a.PID, Comm: "process " + strconv.Itoa(a.PID)}
		}
		sev, worst := Low, ""
		for _, lib := range strings.FieldsFunc(a.Value, func(r rune) bool { return r == ':' || r == ' ' }) {
			if s := preloadSeverity(lib); worst == "" || s.Rank() > sev.Rank() {
				sev, worst = s, lib
			}
		}
		if worst == "" {
			continue
		}
		ev := evidence(p)
		ev["variable"], ev["value"], ev["library"] = a.Flags, a.Value, worst
		out = append(out, Finding{
			CheckID: c.ID(), Technique: c.Technique(), Severity: sev,
			Title: p.Comm + " was started with a library forced in (" + a.Flags + "): " + short(a.Value),
			Detail: "This one program was started with " + a.Flags + " set, which makes it load the named library before all others, " +
				"so that library can replace the program's own functions and hide or steal data. Some software does this on purpose " +
				"(memory allocators such as jemalloc, test tools). A library in a temporary, hidden or home folder is a strong warning sign.",
			Evidence: ev,
			Key:      "P8:" + exeOrComm(p) + ":" + a.Value,
		})
	}
	return out
}
