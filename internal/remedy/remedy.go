// Package remedy writes "how to respond" guides for findings: what to check
// first, how to contain it and how to confirm it is gone.
//
// Driftkey never runs these commands. They are shown for a person to review
// and run on the host. Values in them come from the (possibly hostile)
// target, so every one is shell-quoted, and the commands are built to be safe
// on a host an attacker controls (see commands.go).
package remedy

import (
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

// Step is one instruction, with an optional command to run on the host.
type Step struct {
	Text    string `json:"text"`
	Command string `json:"command,omitempty"`
}

// Guide is the response guide for one finding.
type Guide struct {
	// Investigate holds read-only steps to confirm what it is.
	Investigate []Step `json:"investigate"`
	// Contain holds the steps that stop it, each one changing the host.
	Contain []Step `json:"contain"`
	// Verify says how to confirm the fix.
	Verify string `json:"verify"`
	// Note is a caution, such as keeping evidence first.
	Note string `json:"note,omitempty"`
}

const evidenceNote = "If this may be a real attack, save evidence before changing anything: copy the files involved and note the process details. Removing things first destroys what an investigation needs."

// logins lists recent logins. Newer systems have no last.
const logins = "last -n 50 || sudo journalctl -t sshd -t sshd-session --no-pager -n 50"

// For returns the guide for a finding, or nil when there is none.
func For(f checks.Finding) *Guide {
	if f.Evidence["os"] == "windows" || strings.HasPrefix(f.CheckID, "W") {
		return windowsGuide(f)
	}
	g := guideFor(f)
	if g == nil {
		return nil
	}
	saves, changes := false, false
	for _, st := range append(append([]Step{}, g.Investigate...), g.Contain...) {
		saves = saves || strings.Contains(st.Command, saveDir)
		changes = changes || strings.Contains(st.Command, "sudo mv ") || strings.Contains(st.Command, "sudoedit ")
	}
	add := func(s string) { g.Note = strings.TrimSpace(g.Note + " " + s) }
	if saves {
		add("Copies go to " + saveDir + ", which only root can open. Do not run anything in it, and take it off the host before you rebuild.")
	}
	if f.Evidence["previous_sha256"]+f.Evidence["previous_commands"]+f.Evidence["previous_exec_start"] != "" {
		g.Verify += " If you put back exactly what was accepted before, the rescan says so once more: then mark it as expected."
	}
	if changes {
		add("If root is told \"Operation not permitted\", the file may be locked: lsattr shows an i, and sudo chattr -i takes it off.")
	}
	return g
}

func guideFor(f checks.Finding) *Guide {
	e := f.Evidence
	pid := digits(e["pid"])
	see := Step{Text: "See the full command line, its parent and when it started.", Command: show("{ " + psOne(pid) + "; }")}
	if g := inContainer(f); g != nil {
		return g
	}
	if e["put_back"] != "" { // nothing is left to undo
		return &Guide{
			Investigate: []Step{
				{Text: "Ask whether you or a colleague put it back. The earlier scans show what it was changed to, and when."},
				{Text: "If nobody did, find out who was on the host at that time.", Command: showAll(logins)},
			},
			Contain: []Step{{Text: "Do not remove it: it is what was accepted before. If nobody can explain the change, treat it as an attack that covered its tracks, and look at what else changed at that time."}},
			Verify:  "Mark it as expected once you know who put it back.",
		}
	}
	switch f.CheckID {
	case "K1", "K2", "K3", "K4", "K5", "K6":
		return kubeGuide(f, see)
	case "P1", "P2", "P4":
		return programGuide(f.CheckID, e, pid, see)
	case "P3":
		return &Guide{
			Investigate: []Step{
				see,
				{Text: "See the program that started it.", Command: show("{ " + psOne(digits(e["ppid"])) + "; }")},
				{Text: "Look for recently changed files in the web root (adjust the path).", Command: show("sudo find /var/www -type f -mtime -7 -exec ls -l {} +")},
				{Text: "Check the web server's access log for odd requests around the start time (adjust the path).", Command: show("sudo tail -n 200 /var/log/nginx/access.log")},
			},
			Contain: []Step{
				{Text: "Save the shell's open files and connections before you stop it.", Command: record(pid)},
				stop(pid, "Stop the shell process."),
				{Text: "Move any web shell file you found out of the web root, and patch the application that let it in."},
			},
			Verify: "Rescan the host and watch the web server's log for further requests to the file.",
			Note:   evidenceNote,
		}
	case "P5":
		return &Guide{
			Investigate: []Step{
				see,
				{Text: "See where it connects.", Command: socketsOf(pid)},
				{Text: "Find how it started: check the parent chain and recent logins.", Command: showAll("pstree -sp " + pid + "; " + logins)},
				{Text: "Before you stop it, save the program.", Command: copyProgram(pid)},
				{Text: "Save its open files and its connections.", Command: record(pid)},
			},
			Contain: []Step{
				{Text: "Block the remote address at the firewall (replace ADDRESS with the remote end you saw; use ip6tables for one with colons). Make sure it is not the address you connect from. If there is no iptables here, use the host's own firewall tool or the one in front of it.", Command: "sudo iptables -I OUTPUT -d ADDRESS -j DROP"},
				stop(pid, "Stop the process."),
				{Text: "Treat the account it ran as compromised: change its password and review its SSH keys."},
			},
			Verify: "Rescan the host. A reverse shell means someone had a live session: plan a full investigation, not just this fix.",
			Note:   evidenceNote,
		}
	case "P6":
		tracer := digits(e["tracer_pid"])
		return &Guide{
			Investigate: []Step{
				see,
				{Text: "See the program that is attached to it.", Command: show("{ " + psOne(tracer) + "; }")},
				{Text: "Find who started the debugger.", Command: showAll("pstree -sp " + tracer + "; " + logins)},
			},
			Contain: []Step{
				{Text: "If nobody on your team is debugging it, keep a copy of the attached program.", Command: copyProgram(tracer)},
				stop(tracer, "Then stop the debugger, not the process it is attached to."),
				{Text: "A debugger can read passwords and keys out of the process. If it was not yours, restart the process and change the credentials it handles."},
			},
			Verify: "Rescan the host: the process should have no debugger attached.",
			Note:   evidenceNote,
		}
	case "P7", "P8":
		return libraryGuide(f.CheckID, e, pid, see)
	case "P9":
		return hiddenProcGuide(e, pid)
	case "P10":
		return packetSocketGuide(e, pid, see)
	case "P11":
		return injectedCodeGuide(e, pid, see)
	case "N1":
		return listenerGuide(e)
	case "S1":
		return cronGuide(e)
	case "S2":
		return unitGuide(e)
	case "S3":
		return keyGuide(e)
	case "S4", "A2", "S7":
		return startupGuide(f.CheckID, e)
	case "S5":
		return preloadGuide()
	case "S6":
		return moduleGuide(e)
	case "L3":
		return erasedLoginsGuide(e)
	case "L2":
		return loggingOffGuide(e)
	case "L1":
		return guessedLoginGuide(e)
	case "S10":
		return lockedFilesGuide(e)
	case "S11":
		return hiddenModuleGuide(e)
	case "S9":
		return strayProgramGuide(e)
	case "S8":
		return changedProgramGuide(e)
	case "A1":
		return accountGuide(e)
	case "A3":
		return setuidGuide(e)
	case "X1":
		exe := e["exe"]
		g := &Guide{
			Investigate: []Step{
				owner(exe),
				{Text: "See which processes run it.", Command: running(exe)},
			},
			Contain: []Step{{Text: "If you do not recognize it, investigate it like an unknown process: save a copy, then stop it."}},
			Verify:  "If it is yours, mark it as expected; it will not be reported again.",
		}
		if image := e["image"]; image != "" {
			g.Investigate = []Step{
				{Text: "See which processes run it. The path is inside the container, not on the host.", Command: running(exe)},
				{Text: "Check that the image (" + safe(image) + ") has this program, and ask whether someone opened a shell in the container."},
			}
		} else if systemPath(exe) {
			// Stopping every process of a shell or a system program would
			// take down sessions and services.
			g.Contain = []Step{{Text: "It is in a system folder, where many processes may share it: do not remove it or stop them all. Check it against its package, and look into the one process you do not recognize."}}
		}
		return g
	}
	return nil
}

// Quote makes s safe to paste as one shell word.
func Quote(s string) string {
	if s == "" {
		return "''"
	}
	if strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=@,+") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func proto(s string) string {
	if s == "udp" {
		return "udp"
	}
	return "tcp"
}
