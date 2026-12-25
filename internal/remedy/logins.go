package remedy

// guessedLoginGuide is the response guide for L1, a login after many wrong
// passwords.
func guessedLoginGuide(e map[string]string) *Guide {
	q := Quote
	user, addr := e["user"], e["address"]
	g := &Guide{
		Investigate: []Step{
			{Text: "Ask the owner of the account whether this login was theirs, and whether you run a scanner from this address."},
			{Text: "See every login and failure from this address.", Command: "sudo journalctl _UID=0 -t sshd -t sshd-session --since -7d | grep -F -- " + q(addr) + " | tail -n 50"},
			{Text: "See how long the account was logged in.", Command: "last -i -n 20 -- " + q(user)},
			{Text: "See whether it is logged in now.", Command: "who; sudo ss -tnp state established dst " + q(addr)},
			{Text: "Look at what appeared on the host after the login: Driftkey's incidents and new items, and the account's files."},
		},
		Contain: []Step{
			{Text: "Lock the account's password. Check first that you can still get in another way.", Command: "sudo passwd -l -- " + q(user)},
			{Text: "End the account's sessions.", Command: "sudo pkill -KILL -u " + q(user)},
			{Text: "Block the address at your firewall, and look for it on your other hosts with a Driftkey sweep."},
			{Text: "Turn off password logins (PasswordAuthentication no) where keys can be used, and change this password everywhere else it is used."},
		},
		Verify: "The login stays in the log for a while, so a rescan still sees it. Mark it as expected, or close its incident, once you have dealt with it.",
		Note:   "If someone did guess the password, treat everything the account could reach as exposed. An account with sudo means the whole host. Do not lock or end the account you are logged in with.",
	}
	keepSessions := Step{Text: "Record what the account is running before you end anything.", Command: "ps -u " + q(user) + " -o pid,ppid,lstart,args | sudo tee /root/evidence-sessions-" + safe(user) + ".txt"}
	g.Contain = append([]Step{keepSessions}, g.Contain...)
	if user == "root" {
		// Locking root or killing its processes would take the host down.
		g.Contain = append([]Step{keepSessions, {Text: "This is root: do not lock it blindly or end all its processes. End only the sessions nobody can explain, and change its password from a console or a second session."}}, g.Contain[3:]...)
	}
	return g
}
