package remedy

import "strings"

// saveCode copies the memory of a process that holds code from no file. It
// needs no debugger, which few servers have, and is bounded: a process can map
// far more memory than the disk holds.
func saveCode(pid string) string {
	return makeDir + "sudo cat /proc/" + pid + "/maps | sudo tee " + saveDir + "/maps-" + pid + ".txt" +
		" | grep -E '^[^ ]+ ..x. [^ ]+ [^ ]+ [0-9]+ *($|\\[(heap|anon|stack)|/(dev/zero|SYSV|anon_hugepage))' | head -n 40" +
		" | while read -r a rest; do s=$((0x${a%-*} / 4096)); n=$((0x${a#*-} / 4096 - s)); [ \"$n\" -le 16384 ] || n=16384;" +
		" sudo dd if=/proc/" + pid + "/mem of=" + saveDir + "/code-" + pid + "-${a%-*}.bin bs=4096 skip=\"$s\" count=\"$n\" </dev/null 2>/dev/null; done;" +
		" sudo find " + saveDir + " -name 'code-" + pid + "-*' -size +0 -exec ls -l {} +"
}

// injectedCodeGuide is the response guide for P11, code in a process that comes
// from no file.
func injectedCodeGuide(e map[string]string, pid string, see Step) *Guide {
	exe, gone := strings.CutSuffix(e["exe"], " (deleted)")
	g := &Guide{
		Investigate: []Step{
			{Text: "List the memory areas that hold code. Those with no name at the end, or with /dev/zero, come from no file.", Command: show("sudo grep -E '^[^ ]+ ..x' /proc/" + pid + "/maps")},
			see,
			{Text: "See whether another process of the same program looks the same. If all do, the program itself probably makes the code.", Command: running(exe)},
			{Text: "Ask whether the program has a script engine or is packed. If so, mark it as expected."},
			{Text: "Save the code from memory first: it is nowhere else, and is gone when the process ends.", Command: saveCode(pid)},
			{Text: "Save the list of its open files and network connections.", Command: record(pid)},
			{Text: "Save a copy of the program, even if its file was deleted.", Command: copyProgram(pid)},
		},
		Verify: "Rescan the host: the finding should be gone after a restart of the program. If it comes back, something puts the code in again.",
		Note:   evidenceNote,
	}
	if systemPath(exe) && !gone {
		g.Investigate = append(g.Investigate, matches(exe))
	}
	g.Contain = append(stopOrRestart(pid, exe, "Stop the process. If it is a service you need, restart that service instead."),
		Step{Text: "Whoever put code into another account's process had root. Change the passwords and keys that it handled, and look for how they got in."})
	return g
}
