package remedy

// injectedCodeGuide is the response guide for P11, code in a process that comes
// from no file.
func injectedCodeGuide(e map[string]string, pid string) *Guide {
	return &Guide{
		Investigate: []Step{
			{Text: "List the memory areas that hold code. Those without a name at the end come from no file.", Command: "sudo grep -E '^[^ ]+ ..x' /proc/" + pid + "/maps"},
			{Text: "See the process, its parent and when it started.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid},
			{Text: "See whether another process of the same program looks the same. If all do, the program itself probably makes the code.", Command: "pgrep -af " + Quote(e["comm"])},
			{Text: "Ask whether the program has a script engine or is packed. If so, mark it as expected."},
		},
		Contain: []Step{
			{Text: "Save the process's memory first: this code is nowhere else, and is gone when the process ends.", Command: "sudo gcore -o /root/evidence-core " + pid},
			{Text: "Stop the process, or restart its service. If it is sshd, keep a second session open.", Command: "sudo kill " + pid},
			{Text: "Whoever put code into another account's process had root. Change the passwords and keys that it handled, and look for how they got in."},
		},
		Verify: "Rescan the host: the finding should be gone after a restart of the program. If it comes back, something puts the code in again.",
		Note:   evidenceNote,
	}
}
