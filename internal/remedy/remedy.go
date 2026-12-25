// Package remedy writes "how to respond" guides for findings: what to check
// first, how to contain it and how to confirm it is gone.
//
// Driftkey never runs these commands. They are shown for a person to review
// and run on the host. Values in them come from the (possibly hostile)
// target, so every one is shell-quoted: a pasted command can never do more
// than the guide says.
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

// For returns the guide for a finding, or nil when there is none.
func For(f checks.Finding) *Guide {
	e := f.Evidence
	q := Quote
	pid := digits(e["pid"])
	var g *Guide
	switch f.CheckID {
	case "P1", "P2", "P4":
		if f.CheckID == "P1" && e["replaced"] == "yes" {
			g = &Guide{
				Investigate: []Step{
					{Text: "Check that a package update replaced it.", Command: "grep -h -i -E 'upgrade|updated' /var/log/dpkg.log /var/log/dnf.rpm.log 2>/dev/null | tail -n 30"},
					{Text: "Find the service the process belongs to.", Command: "systemctl status " + pid},
				},
				Contain: []Step{{Text: "Restart that service, or the host, so the new program runs."}},
				Verify:  "Rescan the host: the finding should be gone.",
			}
			break
		}
		exe := strings.TrimSuffix(e["exe"], " (deleted)")
		g = &Guide{
			Investigate: []Step{
				{Text: "See the full command line, its parent and when it started.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid},
				{Text: "List its open files and network connections.", Command: "sudo ls -l /proc/" + pid + "/fd; sudo ss -tunap | grep " + q("pid="+pid+",")},
				{Text: "Save a copy of the running program, even if its file was deleted.", Command: "sudo cp /proc/" + pid + "/exe /root/evidence-" + pid + ".bin"},
			},
			Contain: []Step{
				{Text: "Stop the process once you have the evidence.", Command: "sudo kill " + pid},
			},
			Verify: "Rescan the host: the finding should be gone. If it comes back, something restarts it: check the scheduled jobs, services and startup files tabs.",
			Note:   evidenceNote,
		}
		if script := e["script"]; f.CheckID == "P2" && script != "" {
			// The program is the system's own interpreter: leave it alone.
			g.Investigate[2] = Step{Text: "Save a copy of the script and read it.", Command: "sudo cp " + q(script) + " /root/evidence-" + pid + ".txt && sudo cat -v /root/evidence-" + pid + ".txt"}
			g.Contain = append(g.Contain, Step{Text: "Move the script out of the way (do not delete it yet).", Command: "sudo mv " + q(script) + " /root/quarantine-" + pid + ".txt && sudo chmod 000 /root/quarantine-" + pid + ".txt"})
			break
		}
		if exe != "" && !strings.HasSuffix(e["exe"], " (deleted)") {
			g.Contain = append(g.Contain, Step{Text: "Move the program file out of the way (do not delete it yet).", Command: "sudo mv " + q(exe) + " /root/quarantine-" + pid + ".bin && sudo chmod 000 /root/quarantine-" + pid + ".bin"})
		}
	case "P3":
		g = &Guide{
			Investigate: []Step{
				{Text: "See what the shell is running and who its parent is.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid + "; ps -o pid,cmd -p " + digits(e["ppid"])},
				{Text: "Look for recently changed files in the web root (adjust the path).", Command: "sudo find /var/www -type f -mtime -7 -ls"},
				{Text: "Check the web server's access log for odd requests around the start time.", Command: "sudo tail -n 200 /var/log/nginx/access.log"},
			},
			Contain: []Step{
				{Text: "Stop the shell process.", Command: "sudo kill " + pid},
				{Text: "Move any web shell file you found out of the web root, and patch the application that let it in."},
			},
			Verify: "Rescan the host and watch the web server's log for further requests to the file.",
			Note:   evidenceNote,
		}
	case "P5":
		g = &Guide{
			Investigate: []Step{
				{Text: "See the process, its parent and where it connects.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid + "; sudo ss -tnp | grep " + q("pid="+pid+",")},
				{Text: "Find how it started: check the parent chain and recent logins.", Command: "pstree -sp " + pid + "; last -n 20"},
			},
			Contain: []Step{
				{Text: "Block the remote address at the firewall (replace ADDRESS with the remote end you saw).", Command: "sudo iptables -I OUTPUT -d ADDRESS -j DROP"},
				{Text: "Stop the process.", Command: "sudo kill " + pid},
				{Text: "Treat the account it ran as compromised: change its password and review its SSH keys."},
			},
			Verify: "Rescan the host. A reverse shell means someone had a live session: plan a full investigation, not just this fix.",
			Note:   evidenceNote,
		}
	case "P6":
		tracer := digits(e["tracer_pid"])
		g = &Guide{
			Investigate: []Step{
				{Text: "See the process and the program that is attached to it.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid + "; ps -o pid,ppid,user,lstart,cmd -p " + tracer},
				{Text: "Find who started the debugger.", Command: "pstree -sp " + tracer + "; last -n 20"},
			},
			Contain: []Step{
				{Text: "If nobody on your team is debugging it, stop the attached program.", Command: "sudo kill " + tracer},
				{Text: "A debugger can read passwords and keys out of the process. If it was not yours, restart the process and change the credentials it handles."},
			},
			Verify: "Rescan the host: the process should have no debugger attached.",
			Note:   evidenceNote,
		}
	case "P7":
		g = &Guide{
			Investigate: []Step{
				{Text: "List the odd libraries the process has loaded.", Command: "sudo grep -E 'deleted|/tmp/|/var/tmp/|/dev/shm/|memfd:|/\\.' /proc/" + pid + "/maps"},
				{Text: "See the process, its parent and when it started.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid},
				{Text: "Check whether a package owns the library file, if it still exists.", Command: "dpkg -S " + q(e["library"]) + " || rpm -qf " + q(e["library"])},
			},
			Contain: []Step{
				{Text: "Save a copy of the library if it is still on disk, then stop the process.", Command: "sudo cp " + q(e["library"]) + " /root/evidence-" + pid + ".so; sudo kill " + pid},
			},
			Verify: "Rescan the host: the finding should be gone. If it comes back, something restarts the process with the same library.",
			Note:   evidenceNote,
		}
	case "P8":
		g = &Guide{
			Investigate: []Step{
				{Text: "See the library settings the process was started with.", Command: "sudo tr '\\0' '\\n' < /proc/" + pid + "/environ | grep -E '^LD_(PRELOAD|AUDIT)='"},
				{Text: "See the process, its parent and when it started.", Command: "ps -o pid,ppid,user,lstart,cmd -p " + pid},
				{Text: "Check whether a package owns the library.", Command: "dpkg -S " + q(e["library"]) + " || rpm -qf " + q(e["library"])},
			},
			Contain: []Step{
				{Text: "Find what sets it: the service's Environment= lines, a shell startup file or a wrapper script, and remove it there."},
				{Text: "Stop the process once you have the evidence.", Command: "sudo kill " + pid},
			},
			Verify: "Rescan the host. Restart the service from a clean setting and check that the finding does not return.",
			Note:   evidenceNote,
		}
	case "P9":
		g = hiddenProcGuide(e, pid)
	case "P11":
		g = injectedCodeGuide(e, pid)
	case "P10":
		g = packetSocketGuide(e, pid)
	case "N1":
		port := digits(e["port"])
		g = &Guide{
			Investigate: []Step{
				{Text: "See which program owns the port.", Command: "sudo ss -tulpn | grep " + q(":"+port+" ")},
				{Text: "Check whether a package owns that program.", Command: "dpkg -S " + q(e["exe"]) + " || rpm -qf " + q(e["exe"])},
			},
			Contain: []Step{
				{Text: "If it is not yours, block the port until you know more.", Command: "sudo iptables -I INPUT -p " + proto(e["proto"]) + " --dport " + port + " -j DROP"},
				{Text: "Then stop the program and the service or job that starts it."},
			},
			Verify: "Rescan the host: the listening port should be gone.",
		}
	case "S1":
		// A script in a cron folder or an at job: the finding names the file.
		if p := e["path"]; p != "" {
			g = &Guide{
				Investigate: []Step{
					{Text: "Read the whole file.", Command: "sudo cat " + q(p)},
					{Text: "Check when it was changed.", Command: "sudo stat " + q(p)},
				},
				Contain: []Step{{Text: "Move the file away (keep it as evidence).", Command: "sudo mv " + q(p) + " /root/quarantine-" + base(p)}},
				Verify:  "Rescan the host: the scheduled job should be gone.",
			}
			break
		}
		src := e["source"]
		g = &Guide{
			Investigate: []Step{
				{Text: "Read the whole file the job is in.", Command: "sudo cat " + q(src)},
				{Text: "Check when it was changed and by which account.", Command: "sudo stat " + q(src)},
			},
			Contain: []Step{
				{Text: "Move the job file out of cron's folders (keep it as evidence).", Command: "sudo mv " + q(src) + " /root/quarantine-cron-" + base(src)},
			},
			Verify: "Rescan the host: the scheduled job should be gone. If the file is /etc/crontab or a user crontab, edit out only that line instead (sudo crontab -e -u USER).",
		}
		if strings.HasPrefix(src, "/var/spool/cron/") || src == "/etc/crontab" {
			g.Contain = []Step{{Text: "Remove only that line from the crontab, keeping a backup first.", Command: "sudo cp " + q(src) + " /root/backup-" + base(src) + " && sudo crontab -e -u " + q(e["user"])}}
		}
	case "S2":
		name, path := e["name"], e["path"]
		g = &Guide{
			Investigate: []Step{
				{Text: "Read the unit file and see whether it is running.", Command: "systemctl cat " + q(name) + "; systemctl status " + q(name)},
				{Text: "Check whether a package installed it.", Command: "dpkg -S " + q(path) + " || rpm -qf " + q(path)},
			},
			Contain: []Step{
				{Text: "Stop it and keep it from starting again.", Command: "sudo systemctl disable --now " + q(name)},
				{Text: "Move the unit file out of the way and reload systemd.", Command: "sudo mv " + q(path) + " /root/quarantine-" + base(path) + " && sudo systemctl daemon-reload"},
			},
			Verify: "Rescan the host: the service should be gone, and the program it started should not be running.",
		}
	case "S3":
		file, fp := e["file"], e["fingerprint"]
		g = &Guide{
			Investigate: []Step{
				{Text: "List the keys and their fingerprints in the file.", Command: "sudo ssh-keygen -lf " + q(file)},
				{Text: "Look for logins that used this key.", Command: "sudo journalctl -u ssh -u sshd --since -14d | grep " + q(strings.TrimPrefix(fp, "SHA256:"))},
			},
			Contain: []Step{
				{Text: "Back up the file, then delete the key's line with a text editor.", Command: "sudo cp " + q(file) + " /root/backup-authorized_keys-" + safe(e["user"]) + " && sudo nano " + q(file)},
				{Text: "If the key was used to log in, treat the account as compromised."},
			},
			Verify: "Rescan the host: the key should no longer be listed for " + e["user"] + ".",
		}
	case "S4", "A2", "S7":
		path := e["path"]
		g = &Guide{
			Investigate: []Step{
				{Text: "Read the whole file, including comments.", Command: "sudo cat " + q(path)},
				{Text: "Check when it changed.", Command: "sudo stat " + q(path)},
			},
			Contain: []Step{
				{Text: "Back up the file, then remove the lines you do not recognize.", Command: "sudo cp " + q(path) + " /root/backup-" + base(path) + " && sudo " + editor(f.CheckID) + " " + q(path)},
			},
			Verify: "Rescan the host: the finding should be gone, and the file's lines in the Startup files tab should all be yours.",
		}
		if f.CheckID == "A2" {
			g.Note = "Edit sudo rules with visudo, which checks the syntax: a broken sudoers file can lock everyone out of sudo."
		}
	case "L3":
		g = erasedLoginsGuide(e)
	case "L2":
		g = loggingOffGuide(e)
	case "L1":
		g = guessedLoginGuide(e)
	case "S11":
		g = hiddenModuleGuide(e)
	case "S10":
		g = lockedFilesGuide(e)
	case "S9":
		g = strayProgramGuide(e)
	case "S8":
		g = changedProgramGuide(e)
	case "S5":
		g = &Guide{
			Investigate: []Step{
				{Text: "See what is forced into every program.", Command: "cat /etc/ld.so.preload"},
				{Text: "Check which package owns each library listed.", Command: "for l in $(cat /etc/ld.so.preload); do dpkg -S \"$l\" || rpm -qf \"$l\"; done"},
			},
			Contain: []Step{
				{Text: "Move the preload list away (programs start without it).", Command: "sudo mv /etc/ld.so.preload /root/quarantine-ld.so.preload"},
			},
			Verify: "Rescan the host. A preload rootkit can hide files and processes from the host's own tools, so the safest path is to rebuild the machine from a clean image.",
			Note:   "Save the listed library files before you change anything.",
		}
	case "S6":
		name := e["name"]
		g = &Guide{
			Investigate: []Step{
				{Text: "See where the module came from and whether it is signed.", Command: "modinfo " + q(name)},
				{Text: "Look for when it was loaded.", Command: "sudo journalctl -k --since -14d | grep -i " + q(name)},
			},
			Contain: []Step{
				{Text: "Unload it if nothing needs it.", Command: "sudo modprobe -r " + q(name)},
				{Text: "Keep it from loading again.", Command: "echo " + q("blacklist "+name) + " | sudo tee /etc/modprobe.d/driftkey-blacklist-" + safe(name) + ".conf"},
			},
			Verify: "Rescan the host. A kernel rootkit can hide itself; if you suspect one, rebuild the machine from a clean image.",
		}
	case "A1":
		name := e["name"]
		g = &Guide{
			Investigate: []Step{
				{Text: "See the account's details and groups.", Command: "id " + q(name) + "; getent passwd " + q(name)},
				{Text: "Check its logins.", Command: "last " + q(name) + " | head"},
			},
			Contain: []Step{
				{Text: "Lock the account and expire it (reversible).", Command: "sudo usermod -L -e 1 " + q(name)},
				{Text: "Once you are sure, remove it and keep its home folder as evidence.", Command: "sudo userdel " + q(name)},
			},
			Verify: "Rescan the host: the account should be gone or locked.",
		}
	case "A3":
		path := e["path"]
		g = &Guide{
			Investigate: []Step{
				{Text: "Check whether a package owns it.", Command: "dpkg -S " + q(path) + " || rpm -qf " + q(path)},
				{Text: "See what kind of file it is.", Command: "file " + q(path) + "; sudo stat " + q(path)},
			},
			Contain: []Step{
				{Text: "Remove the set-user-id bit so it no longer grants extra rights.", Command: "sudo chmod u-s,g-s " + q(path)},
			},
			Verify: "Rescan the host: the file should no longer appear in the Owner-rights programs tab.",
		}
	case "X1":
		exe := e["exe"]
		g = &Guide{
			Investigate: []Step{
				{Text: "Check whether a package owns the program.", Command: "dpkg -S " + q(exe) + " || rpm -qf " + q(exe)},
				{Text: "See which processes run it.", Command: "pgrep -af " + q(exe)},
			},
			Contain: []Step{{Text: "If you do not recognize it, investigate it like an unknown process: save a copy, then stop it."}},
			Verify:  "If it is yours, mark it as expected; it will not be reported again.",
		}
	}
	return g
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

// digits keeps a value only if it is a plain number, else a placeholder.
func digits(s string) string {
	if s != "" && len(s) <= 10 && strings.Trim(s, "0123456789") == "" {
		return s
	}
	return "PID"
}

func proto(s string) string {
	if s == "udp" {
		return "udp"
	}
	return "tcp"
}

// base is the last path element, reduced to safe characters for a file name.
func base(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	return safe(p)
}

func safe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, s)
	s = strings.TrimLeft(s, ".")
	if s == "" {
		return "file"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

func editor(check string) string {
	if check == "A2" {
		return "visudo -f"
	}
	return "nano"
}
