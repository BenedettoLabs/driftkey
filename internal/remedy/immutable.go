package remedy

// lockedFilesGuide is the response guide for S10, files locked with chattr.
func lockedFilesGuide(e map[string]string) *Guide {
	q := Quote
	path := e["path"]
	return &Guide{
		Investigate: []Step{
			{Text: "See the lock. An i means it cannot change, an a that it can only grow.", Command: "sudo lsattr -d " + q(path)},
			{Text: "See when it was locked or last changed (Change), and who owns it.", Command: "sudo stat " + q(path)},
			{Text: "Look for other locked files in the same places.", Command: "sudo lsattr -R /etc /var/spool/cron /root/.ssh 2>/dev/null | grep -E '^[^ ]*[ia][^ ]* '"},
			{Text: "Ask whether an administrator or a hardening tool locked it. If so, mark it as expected."},
		},
		Contain: []Step{
			{Text: "Take the lock off. Until then every change to the file fails, for root too.", Command: "sudo chattr -ia " + q(path)},
			{Text: "If an intruder locked it, they had root. Deal with what the file does, and look for a program that locks it again."},
		},
		Verify: "Rescan the host: the finding should be gone. If the lock comes back, something running on the host sets it.",
		Note:   evidenceNote,
	}
}
