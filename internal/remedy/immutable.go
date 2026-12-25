package remedy

import (
	"strconv"
	"strings"
)

// maxLocked is how many paths a finding names (maxListed in package checks).
const maxLocked = 20

// lockedPaths are the locked files that a finding names. A file's name may
// hold the ", " between them: then only the first is sure.
func lockedPaths(e map[string]string) []string {
	all := strings.Split(e["paths"], ", ")
	n, _ := strconv.Atoi(e["count"])
	if len(all) != min(n, maxLocked) || all[0] != e["path"] {
		return []string{e["path"]}
	}
	for _, p := range all {
		if !strings.HasPrefix(p, "/") {
			return []string{e["path"]}
		}
	}
	return all
}

// lockedFilesGuide is the response guide for S10, files locked with chattr.
func lockedFilesGuide(e map[string]string) *Guide {
	path := e["path"]
	paths := lockedPaths(e)
	g := &Guide{
		Investigate: []Step{
			// Taking the lock off sets the change time, so keep it first.
			{Text: "Save the lock and the time it was set (Change): taking the lock off changes that time. An i means the file cannot change, an a that it can only grow.",
				Command: makeDir + "{ sudo lsattr -d " + file(path) + "; sudo stat " + file(path) + "; } 2>&1 | sudo tee " + saved("lock", path) + ".txt | cat -v"},
			{Text: "Look for other locked files in the same places.", Command: show("sudo lsattr -R /etc /var/spool/cron /root/.ssh 2>/dev/null | grep -E '^[^ ]*[ia][^ ]* '")},
			{Text: "Ask whether an administrator or a hardening tool locked it. If so, mark it as expected."},
		},
		Verify: "Rescan the host: the finding should be gone. If the lock comes back, something running on the host sets it.",
		Note:   evidenceNote,
	}
	for i, p := range paths {
		text := "Take the lock off. Do this before the steps for other findings about this file: until then every change to it fails, for root too."
		if i > 0 {
			text = "Do the same for the next one."
		}
		g.Contain = append(g.Contain, Step{Text: text, Command: unlock(p)})
	}
	if n, _ := strconv.Atoi(e["count"]); n > len(paths) {
		g.Contain = append(g.Contain, Step{Text: "More files are locked than are named here. Rescan after this: the finding then names the next ones."})
	}
	g.Contain = append(g.Contain, Step{Text: "If an intruder locked it, they had root. Deal with what the file does, and look for a program that locks it again."})
	return g
}

// unlock takes the lock off one file. chattr leaves a link alone, but it would
// follow a folder that was swapped for one.
func unlock(p string) string {
	return inPlace(p, "sudo chattr -ia "+file(p), "Nothing changed")
}
