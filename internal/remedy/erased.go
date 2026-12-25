package remedy

// erasedLoginsGuide is the response guide for L3, login records that were
// edited.
func erasedLoginsGuide(e map[string]string) *Guide {
	q := Quote
	steps := []Step{{Text: "Keep a copy of the records before they change further.", Command: copyTo(e["path"], saved("copy", e["path"]))}}
	if e["user"] != "" {
		hangUp := "" // never process 1, where it means "read your settings again"
		if pid := digits(e["pid"]); pid != "1" {
			hangUp = "sudo kill -HUP " + pid
		}
		return &Guide{
			Investigate: append(steps,
				Step{Text: "See who is logged in and what they run.", Command: show("w")},
				Step{Text: "See what this session is. The list it comes from can be forged, so check that the process belongs to it.", Command: show("{ " + psOne(digits(e["pid"])) + "; }")},
				Step{Text: "Look for the same login in the SSH log.", Command: show("sudo journalctl -t sshd -t sshd-session --since -7d --no-pager | grep -F -- " + q(e["address"]) + " | tail -n 40")},
				Step{Text: "Ask the owner of the account whether this is their session, and whether they cleaned up these records. A log rotation can also have removed them: see /etc/logrotate.conf and /etc/logrotate.d."}),
			Contain: []Step{{Text: "If nobody can explain it and the process is that session, treat the account as taken over: end the session, then change its password and remove keys nobody knows.", Command: hangUp}},
			Verify:  "Rescan the host: the finding goes away once the session has ended.",
			Note:    "Erasing these records takes root rights, so whoever did it had them. Ending a session loses what is in its memory.",
		}
	}
	return &Guide{
		Investigate: append(steps,
			Step{Text: "See the records around the gap.", Command: show("sudo last -F -f " + file(e["path"]) + " | head -n 60")},
			Step{Text: "See whether the host crashed or lost power, which can cause this.", Command: "journalctl --list-boots --no-pager | tail -n 20"},
			Step{Text: "Compare with the SSH log, which is kept apart.", Command: show("sudo journalctl -t sshd -t sshd-session --since -30d --no-pager | grep Accepted | tail -n 60")}),
		Verify: "The finding stays until the file is rotated or much has been added to it. Mark it as normal once it is explained.",
		Note:   "Erasing these records takes root rights, so whoever did it had them. Look at logs kept elsewhere, such as a central log server.",
	}
}
