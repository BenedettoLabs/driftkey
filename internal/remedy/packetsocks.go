package remedy

// packetSocketGuide is the response guide for P10, a process that reads other
// programs' network traffic.
func packetSocketGuide(e map[string]string, pid string) *Guide {
	if e["pid"] == "" { // no process was found
		return &Guide{
			Investigate: []Step{
				{Text: "List the packet and raw sockets and who holds them.", Command: "sudo ss -0 -n -e -p; sudo ss -w -a -n -e -p"},
				{Text: "Scan again. A socket that no process holds twice in a row points at a hidden process."},
			},
			Contain: []Step{{Text: "If it stays, treat the host as compromised and rebuild it from a clean image."}},
			Verify:  "Rescan the host: the finding should be gone.",
			Note:    evidenceNote,
		}
	}
	return &Guide{
		Investigate: []Step{
			{Text: "See the process, its parent and when it started.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid},
			{Text: "See its packet sockets, with the filter that says what it waits for.", Command: "sudo ss -0 -n -e -b -p; sudo ss -w -a -n -e -p"},
			{Text: "Check whether a package owns the program.", Command: "dpkg -S " + Quote(e["exe"]) + " || rpm -qf " + Quote(e["exe"]) + " || apk info --who-owns " + Quote(e["exe"])},
			{Text: "Ask whether it is a network, monitoring or security product you use. If so, mark it as expected."},
		},
		Contain: []Step{
			{Text: "If nobody can explain it, save a copy of the running program.", Command: "sudo cp /proc/" + pid + "/exe /root/evidence-" + pid + ".bin"},
			{Text: "Stop the process.", Command: "sudo kill " + pid},
			{Text: "It may have seen passwords that crossed the network unencrypted, and may have let someone in without an open port. Change those passwords and look at what else ran on the host."},
		},
		Verify: "Rescan the host: the finding should be gone. If it comes back, something restarts it: check the scheduled jobs, services and startup files tabs.",
		Note:   evidenceNote,
	}
}
