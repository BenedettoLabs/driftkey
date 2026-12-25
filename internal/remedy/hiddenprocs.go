package remedy

import "regexp"

// procMount is the only place this guide unmounts.
var procMount = regexp.MustCompile(`^/proc/[0-9]+(/[^/]+)*$`)

// hiddenProcGuide is the response guide for P9, a hidden process.
func hiddenProcGuide(e map[string]string, pid string) *Guide {
	if point := e["mount_point"]; procMount.MatchString(point) {
		return &Guide{
			Investigate: []Step{
				{Text: "See the mounts over /proc.", Command: show("grep ' /proc/[0-9]' /proc/self/mountinfo")},
			},
			Contain: []Step{
				{Text: "Record the mount before you remove it.", Command: makeDir + "sudo cat /proc/self/mountinfo | sudo tee " + saveDir + "/mounts-" + pid + ".txt >/dev/null"},
				{Text: "Remove the mount, which makes the process visible again. Repeat this until it says that nothing is mounted: there can be several on top of each other.", Command: "sudo umount " + Quote(point)},
				{Text: "See what the process is.", Command: show("{ " + psOne(pid) + "; }")},
				{Text: "See which program it runs and what it has open.", Command: record(pid)},
				{Text: "Save a copy of the program.", Command: copyProgram(pid)},
				stop(pid, "Then stop the process."),
				{Text: "Find what made the mount (startup files, cron, services) and remove it."},
			},
			Verify: "Rescan the host: there should be no mount over /proc and the finding should be gone.",
			Note:   evidenceNote,
		}
	}
	return &Guide{
		Investigate: []Step{
			{Text: "Read the process by its number.", Command: showAll("sudo cat /proc/" + pid + "/status; sudo ls -l /proc/" + pid + "/exe /proc/" + pid + "/cwd")},
			{Text: "Check for a library forced into every program.", Command: show("sudo cat /etc/ld.so.preload")},
		},
		Contain: []Step{
			{Text: "Save a copy of the program.", Command: copyProgram(pid)},
			{Text: "Treat the host as compromised. Cut it off from the network, once you have another way in such as a console, and rebuild it from a clean image."},
		},
		Verify: "Rescan the rebuilt host: the finding should not appear.",
		Note:   evidenceNote,
	}
}
