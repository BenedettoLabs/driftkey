package checks

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// guessedLogin is L1: a login with a password from an address that had just
// tried many wrong ones.
type guessedLogin struct{}

func (guessedLogin) ID() string        { return "L1" }
func (guessedLogin) Technique() string { return "T1110" }

// routineDays is on how many days the same account and address must show the
// same few failures before a login to count as a habit.
const routineDays = 3

func (c guessedLogin) Run(f collect.Facts) []Finding {
	if f.Logins == nil {
		return nil
	}
	// A script that always tries an old password first would raise a new
	// alert every day. It is reported once, and stays the same finding.
	// Only its own few failures count as habit.
	type pair struct{ user, addr string }
	small := func(g collect.GuessedLogin) bool { return g.Names == 1 && g.Own == g.Failures && g.Failures < 50 }
	days := map[pair]map[string]bool{}
	latest := map[pair]collect.GuessedLogin{}
	for _, g := range f.Logins.Guessed {
		if p := (pair{g.User, g.Address}); small(g) {
			if days[p] == nil {
				days[p] = map[string]bool{}
			}
			days[p][g.At.Format(time.DateOnly)] = true
			latest[p] = g
		}
	}
	var out []Finding
	for _, g := range f.Logins.Guessed {
		p := pair{g.User, g.Address}
		if len(days[p]) >= routineDays && small(g) {
			if g != latest[p] {
				continue
			}
			fd := c.one(g)
			fd.Severity = Medium
			fd.Title = "Logins as " + g.User + " from " + g.Address + " keep following wrong passwords"
			fd.Detail = fmt.Sprintf("On %d days of the last week, this address gave the wrong password for this account many times and then the right one. "+
				"A script or program with an old password does this. Find it and correct it, so that real guessing stands out.", len(days[p]))
			fd.Key = "L1:" + g.User + ":" + g.Address + ":often"
			out = append(out, fd)
			continue
		}
		out = append(out, c.one(g))
	}
	return out
}

func (c guessedLogin) one(g collect.GuessedLogin) Finding {
	ip := net.ParseIP(g.Address)
	public := ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	names := "for " + strconv.Itoa(g.Names) + " account names"
	switch {
	case g.Names < 0:
		names = "for an unknown number of account names"
	case g.Names == 1:
		names = "for one account name"
	case g.Names >= 50:
		names = "for 50 or more account names"
	}
	fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
		Title: "Someone logged in as " + g.User + " from " + g.Address + " after many wrong passwords",
		Detail: fmt.Sprintf("This address tried %d wrong passwords, %s, and then logged in with a password. Someone who guesses passwords until one works leaves this trace. "+
			"So does a script with an old password that was then corrected, or a security scanner you run yourself.", g.Failures, names),
		Evidence: map[string]string{"user": g.User, "address": g.Address, "method": g.Method, "failures": strconv.Itoa(g.Failures),
			"first_failure": g.From.Format(time.RFC3339), "last_failure": g.To.Format(time.RFC3339), "login": g.At.Format(time.RFC3339)},
		Key: "L1:" + g.User + ":" + g.Address + ":" + g.Stamp,
	}
	if g.Names >= 0 {
		fd.Evidence["names_tried"] = strconv.Itoa(g.Names)
	}
	if g.Own >= 0 {
		fd.Evidence["failures_for_this_account"] = strconv.Itoa(g.Own)
	}
	switch {
	case g.Own == 0:
		fd.Title = "Someone logged in as " + g.User + " from " + g.Address + ", which had been guessing passwords"
		fd.Detail = fmt.Sprintf("This address tried %d wrong passwords, %s, but none for %s, which then got in at the first try. "+
			"Someone who tries one password on many accounts leaves this trace. So does an ordinary login from behind the same router, proxy or jump host as whoever was guessing.", g.Failures, names, g.User)
		if !public {
			fd.Severity = Medium
		}
	case g.Failures >= 20 && (g.Names >= 3 || g.Names < 0), g.Failures >= 50 && public:
		fd.Severity = Critical
	case g.Failures < 20 && g.Names == 1:
		// Could still be a person who forgot theirs.
		fd.Severity = Medium
	}
	return fd
}

// Past reports a check whose findings are about something that happened, not
// about something that is on the host. No later scan can show them gone.
func Past(checkID string) bool { return checkID == "L1" }
