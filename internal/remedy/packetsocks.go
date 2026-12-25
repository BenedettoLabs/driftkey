package remedy

import "slices"

// packetSockets lists the sockets that see other programs' traffic. The
// kernel's own tables have no process names, but every host has them.
const packetSockets = "{ { sudo ss -0 -n -e -b -p && sudo ss -w -a -n -e -p; } 2>/dev/null || sudo cat /proc/net/packet /proc/net/raw; }"

// packetSocketGuide is the response guide for P10, a process that reads other
// programs' network traffic.
func packetSocketGuide(e map[string]string, pid string, see Step) *Guide {
	if e["pid"] == "" { // no process was found
		return &Guide{
			Investigate: []Step{
				{Text: "List the packet and raw sockets and who holds them.", Command: show(packetSockets)},
				{Text: "Save the list.", Command: makeDir + packetSockets + " | sudo tee " + saveDir + "/packet-sockets.txt >/dev/null"},
				{Text: "Scan again. A socket that no process holds twice in a row points at a hidden process."},
			},
			Contain: []Step{{Text: "If it stays, treat the host as compromised and rebuild it from a clean image."}},
			Verify:  "Rescan the host: the finding should be gone.",
			Note:    evidenceNote,
		}
	}
	// It is handled like a program or script in an odd place.
	g := programGuide("P2", e, pid, see)
	g.Investigate = slices.Insert(g.Investigate, 1,
		Step{Text: "See its packet sockets, with the filter that says what it waits for.", Command: show(packetSockets)},
		Step{Text: "Ask whether it is a network, monitoring or security product you use. If so, mark it as expected."})
	g.Contain = slices.Concat(stopOrRestart(pid, e["exe"], "If nobody can explain it, stop the process. If it manages the host's network, you may lose your connection: have another way in, such as a console."),
		g.Contain[1:],
		[]Step{{Text: "It may have seen passwords that crossed the network unencrypted, and may have let someone in without an open port. Change those passwords and look at what else ran on the host."}})
	return g
}
