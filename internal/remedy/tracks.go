package remedy

import "strings"

// loggingOffGuide is the response guide for L2, logging that is turned off.
func loggingOffGuide(e map[string]string) *Guide {
	q := Quote
	if unit := e["unit"]; unit != "" {
		g := &Guide{
			Investigate: []Step{
				{Text: "See its state and why it stopped.", Command: "systemctl status --no-pager " + q(unit)},
				{Text: "See who stopped or masked it, if another log still has it.", Command: "sudo journalctl --since -7d --no-pager | grep -E 'systemctl|" + strings.TrimSuffix(safe(unit), ".service") + "' | tail -n 40"},
				{Text: "Ask whether the host uses another log service on purpose."},
			},
			Contain: []Step{{Text: "If nobody can explain it, turn it on again.", Command: "sudo systemctl unmask " + q(unit) + " && sudo systemctl start " + q(unit)}},
			Verify:  "Rescan the host: the finding should be gone.",
			Note:    "Anything that happened while it was off is not in its log. Look at logs kept elsewhere, such as a central log server.",
		}
		return g
	}
	path := e["path"]
	return &Guide{
		Investigate: []Step{
			{Text: "See when the link was made and by whom.", Command: "sudo stat " + q(path)},
			{Text: "Ask whether an administrator set this up. If not, look at who logged in at about that time."},
		},
		Contain: []Step{{Text: "If nobody can explain it, remove the link. Nothing is lost: it leads nowhere.", Command: "sudo rm -- " + q(path)}},
		Verify:  "Rescan the host: the finding should be gone. A log service may need a restart before it writes to the file again.",
		Note:    "What was meant for this file is gone. Look at other logs, such as the systemd journal or a central log server.",
	}
}
