package remedy

import "strings"

// loggingOffGuide is the response guide for L2, logging that is turned off.
func loggingOffGuide(e map[string]string) *Guide {
	if unit := e["unit"]; unit != "" {
		g := &Guide{
			Investigate: []Step{
				{Text: "See its state and why it stopped.", Command: show("LC_ALL=C systemctl status --no-pager " + arg(unit))},
				{Text: "See who stopped or masked it, if another log still has it.", Command: show("sudo journalctl --since -7d --no-pager | grep -E 'systemctl|" + strings.TrimSuffix(safe(unit), ".service") + "' | tail -n 40")},
				{Text: "Ask whether the host uses another log service on purpose."},
			},
			Contain: []Step{{Text: "If nobody can explain it, turn it on again.", Command: "sudo systemctl unmask " + arg(unit) + "; sudo systemctl unmask --runtime " + arg(unit) + "; sudo systemctl start " + arg(unit)}},
			Verify:  "Rescan the host: the finding should be gone.",
			Note:    "Anything that happened while it was off is not in its log. Look at logs kept elsewhere, such as a central log server.",
		}
		return g
	}
	path := e["path"]
	remove := []Step{{Text: "If nobody can explain it, move the link itself away. Nothing is lost: it leads nowhere.", Command: moveAway(path)}}
	remove = append(remove, writeAgain(path)...)
	return &Guide{
		Investigate: []Step{
			{Text: "See when the link was made and by whom.", Command: show("sudo stat " + file(path))},
			{Text: "Ask whether an administrator set this up. If not, look at who logged in at about that time."},
		},
		Contain: remove,
		Verify:  "Rescan the host: the finding should be gone. Check that the file fills again: the finding also goes away when the file is missing.",
		Note:    "What was meant for this file is gone. Look at other logs, such as the systemd journal or a central log server.",
	}
}

// writeAgain makes a log work again after its link is removed. The programs
// that write some of these files never create them.
func writeAgain(path string) []Step {
	again := func(mode string) []Step {
		return []Step{{Text: "Make the file again. Logins are only recorded when it exists.", Command: "sudo install -m " + mode + " -g utmp /dev/null " + Quote(path)}}
	}
	switch path {
	case "/var/log/wtmp", "/var/log/lastlog":
		return again("664")
	case "/var/log/btmp":
		return again("660")
	case "/var/log/journal":
		return []Step{{Text: "Make the folder again, so the journal is kept on disk.", Command: "sudo mkdir /var/log/journal && sudo systemd-tmpfiles --create --prefix /var/log/journal && sudo systemctl restart systemd-journald"}}
	case "/var/log/audit/audit.log":
		return []Step{{Text: "Restart the audit service so it makes the file again.", Command: "sudo service auditd restart"}}
	case "/var/log/auth.log", "/var/log/secure", "/var/log/messages", "/var/log/syslog":
		return []Step{{Text: "Restart the log service so it makes the file again. Use its own name if the host does not use rsyslog.", Command: "sudo systemctl restart rsyslog"}}
	}
	return nil
}
