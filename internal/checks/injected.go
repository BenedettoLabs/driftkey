package checks

import (
	"path"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// injectedCode is P11: a process has executable memory with no file behind it.
// Code that an intruder puts into a running program is there, but so is what
// language runtimes and search engines generate while they run, so what counts
// is which program it is.
type injectedCode struct{}

func (injectedCode) ID() string        { return "P11" }
func (injectedCode) Technique() string { return "T1055" }

var (
	// fixedPrograms never generate code. Intruders like to hide in them,
	// because they run everywhere, for ever and often as root.
	fixedPrograms = set("sshd", "sshd-session", "sshd-auth", "sftp-server", "ssh-agent", "sudo", "su", "login", "agetty", "getty",
		"cron", "crond", "atd", "init", "systemd", "dbus-daemon", "dbus-broker", "dbus-broker-launch", "rsyslogd", "syslog-ng", "auditd",
		"chronyd", "ntpd", "dhclient", "dhcpcd", "wpa_supplicant", "irqbalance", "sleep", "sh", "bash", "dash", "busybox")
	// codeMakers have their code generator built in. For others the scan
	// sees the library that does it.
	codeMakers = []string{"java", "node", "deno", "bun", "chrome", "chromium", "electron", "firefox", "code", "python", "pypy", "ruby", "php",
		"luajit", "beam.smp", "dotnet", "mono", "sbcl", "julia", "qemu-", "mongo", "envoy", "nginx", "openresty", "wasm", "polkitd", "gjs", "redis-server", "valgrind", "wine", "box64"}
)

func makesCode(name string) bool {
	for _, p := range codeMakers {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (c injectedCode) Run(f collect.Facts) []Finding {
	procs := byPID(f.Processes)
	at := map[string]int{}
	count := map[string]int{}
	var out []Finding
	for _, a := range f.ProcMem {
		if a.Kind != "code" {
			continue
		}
		p, ok := procs[a.PID]
		if !ok || p.Exe == "" {
			continue // it ended, or it is a new program by now
		}
		flags := "," + a.Flags + ","
		name := path.Base(trimDeleted(p.Exe))
		fixed := fixedPrograms[name] || strings.HasPrefix(name, "systemd-")
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High, Evidence: evidence(p)}
		fd.Evidence["code_kb"], fd.Evidence["memory"] = a.Value, strings.Split(a.Flags, ",")[0]
		switch {
		case strings.Contains(flags, ",hollow,"):
			fd.Title = p.Comm + " does not run the code of its own program file"
			fd.Detail = "None of the code in this process comes from " + trimDeleted(p.Exe) + ", which it claims to be; it runs " + a.Value + " kB of code from memory instead. " +
				"Intruders start a harmless program and replace what is in it. A program packed with a tool such as UPX, which unpacks itself in memory, looks the same."
			fd.Evidence["hollow"] = "yes"
			if !fixed && (strings.Contains(flags, ",engine,") || makesCode(name)) {
				fd.Severity = Medium // some runtimes move their own code into large memory pages
			}
			fd.Key = "P11:hollow:" + trimDeleted(p.Exe)
		case fixed:
			fd.Title = p.Comm + " has code in its memory that comes from no file"
			fd.Detail = "This process runs " + a.Value + " kB of code that was put into its memory while it ran. Browsers and language runtimes make code like that; this program never does. " +
				"Intruders put their code into a trusted program so that it runs under its name and leaves no file."
			fd.Key = "P11:" + trimDeleted(p.Exe)
		case strings.Contains(flags, ",engine,"), makesCode(name):
			continue
		default:
			fd.Severity = Medium
			fd.Title = p.Comm + " runs code from memory that comes from no file"
			fd.Detail = "This process has " + a.Value + " kB of code in its memory that was not loaded from a file. Programs with a built-in script engine or a fast pattern search make code while they run, and this may be one that Driftkey does not know. " +
				"Code that an intruder put into the process looks the same."
			fd.Key = "P11:" + trimDeleted(p.Exe)
		}
		// Many processes of one program are one finding.
		if i, ok := at[fd.Key]; ok {
			count[fd.Key]++
			out[i].Evidence["processes"] = strconv.Itoa(count[fd.Key] + 1)
			continue
		}
		at[fd.Key] = len(out)
		out = append(out, fd)
	}
	return out
}
