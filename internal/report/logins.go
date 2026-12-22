package report

import (
	"github.com/BenedettoLabs/driftkey/internal/incident"
)

// loginSection lists the SSH logins that may explain how an incident began.
func loginSection(w func(string, ...any), hosts []incident.HostLogins, val func(string, int) string) {
	rows := 0
	for _, h := range hosts {
		rows += len(h.Logins)
	}
	if rows == 0 {
		return
	}
	w("## SSH logins around this time\n\nLogins between the last scan that did not see any of this and the first that did, and others that share a key or an address with it. " +
		"Ordinary logins are listed too. These times are when a login happened, from the host's own log, which an intruder with root can change.\n\n")
	w("| Host | Account | From | How | Logins | First | Last | Stands out |\n|---|---|---|---|---|---|---|---|\n")
	n := 0
	for _, h := range hosts {
		for _, l := range h.Logins {
			if n++; n > maxRows {
				w("| *%d more; see Driftkey* | | | | | | | |\n\n", rows-maxRows)
				return
			}
			why := ""
			for i, r := range l.Why {
				if i > 0 {
					why += "; "
				}
				why += incident.LoginReasons[r]
			}
			how := val(l.Method, 40)
			if l.Key != "" {
				how += " " + val(l.Key, 80)
			}
			w("| %s | %s | %s | %s | %d | %s | %s | %s |\n", val(h.Target, 160), val(l.User, 80), Defang(val(l.Address, 80)), how, l.Count, stamp(l.First), stamp(l.Last), why)
		}
	}
	w("\n")
}
