package checks

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// guessedLogin is L1: a login with a password from an address that had just
// tried many wrong ones.
type guessedLogin struct{}

func (guessedLogin) ID() string        { return "L1" }
func (guessedLogin) Technique() string { return "T1110" }

func (c guessedLogin) Run(f collect.Facts) []Finding {
	if f.Logins == nil {
		return nil
	}
	type pair struct{ user, addr string }
	direct := map[pair]bool{}
	for _, g := range f.Logins.Guessed {
		if !g.Shared {
			direct[pair{g.User, g.Address}] = true
		}
	}
	var out []Finding
	behind := map[string][]collect.GuessedLogin{} // by private address
	var order []string
	for _, g := range f.Logins.Guessed {
		switch {
		case !g.Shared:
			out = append(out, c.guessed(g)...)
		case direct[pair{g.User, g.Address}]:
			// Reported already, with more to go on.
		case publicAddress(g.Address):
			fd := c.finding(g, g.Worst, ":others")
			fd.Title = "Someone logged in as " + g.User + " from " + g.Address + ", which had been guessing passwords"
			fd.Detail = fmt.Sprintf("This address tried %d wrong passwords, %s, few or none of them for %s, and then logged in as %s with a password. "+
				"Someone who tries one password on many accounts leaves this trace. So does an ordinary login from behind the same router as whoever was guessing.",
				g.Worst.Failures, namesTried(g.Worst.Names), g.User, g.User)
			out = append(out, fd)
		default:
			if behind[g.Address] == nil {
				order = append(order, g.Address)
			}
			behind[g.Address] = append(behind[g.Address], g)
		}
	}
	// Behind a proxy or a jump host everyone has the same address, so its
	// logins are one finding.
	for _, addr := range order {
		gs := behind[addr]
		worst := gs[0]
		var users []string
		for _, g := range gs {
			if len(users) < 20 && !slices.Contains(users, g.User) {
				users = append(users, g.User)
			}
			if g.Worst.Failures > worst.Worst.Failures {
				worst = g
			}
		}
		fd := c.finding(worst, worst.Worst, "")
		fd.Severity = Medium
		fd.Key = "L1:" + addr + ":others"
		fd.Title = "People log in from " + addr + ", where someone is also guessing passwords"
		fd.Detail = fmt.Sprintf("This address tried %d wrong passwords, %s, few or none of them for the accounts that then logged in from it. "+
			"If it is a proxy, router or jump host, the guessing may come from someone else behind it: find out who. "+
			"If it is a single machine, treat these logins as suspicious.", worst.Worst.Failures, namesTried(worst.Worst.Names))
		delete(fd.Evidence, "user")
		fd.Evidence["users"] = strings.Join(users, ", ")
		out = append(out, fd)
	}
	return out
}

// guessed reports the logins of an account whose own password was tried many
// times: the one after the most failures and the latest, each apart, so that
// one a person has dealt with does not hide the next. A script that always
// tries an old password first would raise a new alert every day; logins after
// about the same few failures, again and again, are one lasting finding.
func (c guessedLogin) guessed(g collect.GuessedLogin) []Finding {
	few := max(20, 2*g.Least)
	usual := func(t collect.GuessTry) bool { return t.Names == 1 && t.Failures < 50 && t.Failures <= few }
	habit := (g.Days >= 3 || g.Times >= 10) && usual(g.Latest)
	var out []Finding
	if !habit || !usual(g.Worst) {
		out = append(out, c.finding(g, g.Worst, ":"+g.Worst.Stamp))
	}
	if habit {
		fd := c.finding(g, g.Latest, ":often")
		fd.Severity = Medium
		fd.Title = "Logins as " + g.User + " from " + g.Address + " keep following wrong passwords"
		fd.Detail = fmt.Sprintf("%d times in the last week, this address gave wrong passwords for this account and then the right one. "+
			"A script or program with an old password does this. Find it and correct it, so that real guessing stands out. If there is no such script, treat it as guessing.", g.Times)
		out = append(out, fd)
	} else if g.Latest != g.Worst {
		out = append(out, c.finding(g, g.Latest, ":"+g.Latest.Stamp))
	}
	return out
}

func (c guessedLogin) finding(g collect.GuessedLogin, t collect.GuessTry, key string) Finding {
	fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
		Title: "Someone logged in as " + g.User + " from " + g.Address + " after many wrong passwords",
		Detail: fmt.Sprintf("This address tried %d wrong passwords, %s, and then logged in with a password. Someone who guesses passwords until one works leaves this trace. "+
			"So does a script with an old password that was then corrected, or a security scanner you run yourself.", t.Failures, namesTried(t.Names)),
		Evidence: map[string]string{"user": g.User, "address": g.Address, "method": g.Method, "failures": strconv.Itoa(t.Failures),
			"failures_for_this_account": strconv.Itoa(t.Own), "times": strconv.Itoa(g.Times),
			"first_failure": t.From.Format(time.RFC3339), "last_failure": t.To.Format(time.RFC3339), "login": t.At.Format(time.RFC3339)},
		Key: "L1:" + g.User + ":" + g.Address + key,
	}
	if t.Names >= 0 {
		fd.Evidence["names_tried"] = strconv.Itoa(t.Names)
	}
	switch {
	case t.Own < 10:
	case t.Failures >= 20 && (t.Names >= 3 || t.Names < 0), t.Failures >= 50 && publicAddress(g.Address):
		fd.Severity = Critical
	case t.Failures < 20 && t.Names == 1:
		// Could still be a person who forgot theirs.
		fd.Severity = Medium
	}
	return fd
}

func namesTried(n int) string {
	switch {
	case n < 0:
		return "for an unknown number of account names"
	case n == 1:
		return "for one account name"
	case n >= 50:
		return "for 50 or more account names"
	}
	return "for " + strconv.Itoa(n) + " account names"
}

func publicAddress(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// Past reports a check whose findings are about something that happened, not
// about something that is on the host. No later scan can show them gone.
func Past(checkID string) bool { return checkID == "L1" }
