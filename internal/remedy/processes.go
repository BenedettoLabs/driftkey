package remedy

import (
	"path"
	"strings"
)

// Guides about one running process.

// record saves what a process has open.
func record(pid string) string {
	return makeDir + "{ sudo ls -l /proc/" + pid + "/fd /proc/" + pid + "/cwd /proc/" + pid + "/exe; " + sockets("-tunap") + "; } 2>&1 | sudo tee " + saveDir + "/open-files-" + pid + ".txt | cat -v"
}

func programGuide(check string, e map[string]string, pid string, see Step) *Guide {
	if check == "P1" && e["replaced"] == "yes" {
		return &Guide{
			Investigate: []Step{
				{Text: "Check that a package update replaced it.", Command: show("grep -h -i -E 'upgrade|updated' /var/log/dpkg.log /var/log/dnf.rpm.log 2>/dev/null | tail -n 30")},
				{Text: "Find the service the process belongs to.", Command: show("LC_ALL=C systemctl status --no-pager " + pid)},
			},
			Contain: []Step{
				{Text: "If an update explains it, restart that service, or the host, so the new program runs. Keep a second session open when the service is SSH."},
				{Text: "If no update explains it, restart nothing yet: keep a copy of the running program first.", Command: copyProgram(pid)},
			},
			Verify: "Rescan the host: the finding should be gone.",
		}
	}
	exe, gone := strings.CutSuffix(e["exe"], " (deleted)")
	g := &Guide{
		Investigate: []Step{
			see,
			{Text: "Save the list of its open files and network connections.", Command: record(pid)},
			{Text: "Save a copy of the running program, even if its file was deleted.", Command: copyProgram(pid)},
		},
		Contain: []Step{stop(pid, "Stop the process once you have the evidence.")},
		Verify:  "Rescan the host: the finding should be gone. If it comes back, something restarts it: check the scheduled jobs, services and startup files tabs.",
		Note:    evidenceNote,
	}
	script := e["script"]
	switch {
	case check == "P2" && script != "" && !systemPath(script):
		// The program is the system's own interpreter: leave it alone.
		if !strings.HasPrefix(script, "/") {
			g.Investigate[2] = Step{Text: "Find the script it runs (" + script + ") from the folder the process is in, and save a copy of it.", Command: show("sudo ls -l /proc/" + pid + "/cwd")}
			break
		}
		g.Investigate[2] = Step{Text: "Save a copy of the script.", Command: copyTo(script, saved("copy", script))}
		// The finding has the arguments joined by spaces, so a name with a
		// space in it ends too early.
		g.Investigate = append(g.Investigate, Step{Text: "See each argument on a line of its own. If the script's real name has a space in it, use that name, in quotes, in the commands here.", Command: show("sudo cat /proc/" + pid + "/cmdline | tr '\\0' '\\n'")})
		g.Investigate = append(g.Investigate, Step{Text: "Read the copy.", Command: show("sudo cat " + saved("copy", script))})
		g.Contain = append(g.Contain, moveNamed(script, e["user"], "Move the script out of the way (do not delete it yet)."))
	case systemPath(exe) || systemPath(script):
		// Moving a shell or a service's program away can break the host.
		g.Contain = append(g.Contain, Step{Text: "Its file is in a system folder, so leave it in place: check which package owns it and whether it was changed.", Command: owners(exe)})
	case strings.HasPrefix(exe, "/") && !gone:
		g.Contain = append(g.Contain, move(exe, "Move the program file out of the way (do not delete it yet)."))
	}
	return g
}

// libraryGuide is for P7 and P8, an odd library in a process.
func libraryGuide(check string, e map[string]string, pid string, see Step) *Guide {
	lib, gone := strings.CutSuffix(e["library"], " (deleted)")
	onDisk := strings.HasPrefix(lib, "/") && !strings.HasPrefix(lib, "/memfd:") && !gone
	first := Step{Text: "List the odd libraries the process has loaded.", Command: show("sudo grep -E 'deleted|/tmp/|/var/tmp/|/dev/shm/|memfd:|/\\.' /proc/" + pid + "/maps")}
	if check == "P8" {
		first = Step{Text: "See the library settings the process was started with.", Command: show("sudo cat /proc/" + pid + "/environ | tr '\\0' '\\n' | grep -E '^LD_(PRELOAD|AUDIT)='")}
	}
	g := &Guide{
		Investigate: []Step{first, see},
		Contain:     []Step{{Text: "Save a copy of the program.", Command: copyProgram(pid)}},
		Verify:      "Rescan the host: the finding should be gone. If it comes back, something restarts the process with the same library.",
		Note:        evidenceNote,
	}
	if onDisk {
		g.Investigate = append(g.Investigate, owner(lib))
		g.Contain = append(g.Contain, Step{Text: "Save a copy of the library.", Command: copyTo(lib, saved("copy", lib))})
	}
	if check == "P8" {
		g.Contain = append(g.Contain, Step{Text: "Find what sets it: the service's Environment= lines, a shell startup file or a wrapper script, and remove it there."})
		g.Verify = "Rescan the host. Restart the service from a clean setting and check that the finding does not return."
	}
	g.Contain = append(g.Contain, stop(pid, "Then stop the process. If it is SSH or another service you need, restart it with systemctl instead, keeping a second session open."))
	return g
}

// programOf is the file a command line runs: the first program named by its
// full path, or what an interpreter was given to run.
func programOf(command string) string {
	shell := false
	for _, f := range strings.Fields(strings.TrimLeft(command, "-@:+! ")) {
		f = strings.Trim(f, `"';&|()`)
		if !strings.HasPrefix(f, "/") {
			if !shell {
				return ""
			}
			continue
		}
		if interpreters.MatchString(path.Base(f)) {
			shell = true
			continue
		}
		if shell && (systemPath(f) || strings.HasPrefix(f, "/dev/")) {
			continue
		}
		return f
	}
	return ""
}
