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
	var out []Finding
	behind := map[string][]collect.GuessedLogin{} // by private address
	var order []string
	for _, g := range f.Logins.Guessed {
		switch {
		case !g.Shared:
			out = append(out, c.episodes(g, "")...)
		case publicAddress(g.Address):
			for _, fd := range c.episodes(g, ":others") {
				fd.Title = "Someone logged in as " + g.User + " from " + g.Address + ", which had been guessing passwords"
				fd.Detail = "This address tried " + fd.Evidence["failures"] + " wrong passwords, few or none of them for " + g.User + ", and then logged in as " + g.User + " with a password. " +
					"Someone who tries one password on many accounts leaves this trace. So does an ordinary login from behind the same router as whoever was guessing."
				out = append(out, fd)
			}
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
		var latest time.Time
		for _, g := range gs {
			if g.Latest.At.After(latest) {
				latest = g.Latest.At
			}
			if len(users) < 20 && !slices.Contains(users, g.User) {
				users = append(users, g.User)
			}
			if g.Worst.Failures > worst.Worst.Failures {
				worst = g
			}
		}
		fd := c.finding(worst, worst.Worst, "")
		fd.Severity = Medium
		fd.Key = "L1:" + addr + ":others" + month(latest)
		fd.Title = "People log in from " + addr + ", where someone is also guessing passwords"
		fd.Detail = fmt.Sprintf("This address tried %d wrong passwords, %s, few or none of them for the accounts that then logged in from it. "+
			"If it is a proxy, router or jump host, the guessing may come from someone else behind it: find out who. "+
			"If it is a single machine, treat these logins as suspicious.", worst.Worst.Failures, namesTried(worst.Worst.Names))
		delete(fd.Evidence, "user")
		fd.Evidence["users"] = strings.Join(users, ", ")
		out = append(out, fd)
	}
	if n := f.Logins.MoreGuessed; n > 0 && len(f.Logins.Guessed) > 0 {
		last := f.Logins.Guessed[len(f.Logins.Guessed)-1].Latest.At
		out = append(out, Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title: fmt.Sprintf("%d more accounts or addresses logged in after many wrong passwords", n),
			Detail: "Only those with the most wrong passwords and the latest ones are reported one by one. So many at once means that " +
				"guessing works on this host, or that someone fills the log to hide a login among them. Read the SSH log on the host for the others.",
			Evidence: map[string]string{"count": strconv.Itoa(n)},
			Key:      "L1:more" + month(last)})
	}
	return out
}

// month ends the key of a finding that lasts. Closing or accepting one must
// not silence the same address for good, so it is raised again in a new month.
func month(t time.Time) string { return ":" + t.UTC().Format("2006-01") }

// episodes reports the logins of an account from one address after many wrong
// passwords: the one after the most failures and the latest, each apart, so
// that one a person has dealt with does not hide the next. Some do not stop: a
// script that always tries an old password first, or people behind a proxy that
// others guess from. Those would raise a new alert every day, so they are one
// finding that lasts.
func (c guessedLogin) episodes(g collect.GuessedLogin, class string) []Finding {
	few := max(20, 2*g.Least)
	usual := func(t collect.GuessTry) bool {
		// Failures for other accounts never start over, so their number says
		// nothing here. Many for this account are never usual.
		return t.Failures <= few || g.Shared || t.Names != 1 && t.Own < 50 && !publicAddress(g.Address)
	}
	lasting := (g.Days >= 3 || g.Times >= 10) && usual(g.Latest)
	var out []Finding
	if !lasting || !usual(g.Worst) {
		out = append(out, c.finding(g, g.Worst, class+":"+g.Worst.Stamp))
	}
	if lasting {
		fd := c.finding(g, g.Latest, class+":often"+month(g.Latest.At))
		if g.Latest.Names == 1 && g.Latest.Failures < 50 {
			fd.Severity = Medium
		}
		fd.Title = "Logins as " + g.User + " from " + g.Address + " keep following wrong passwords"
		fd.Detail = fmt.Sprintf("%d times in the last week, this address gave many wrong passwords and then logged in as %s, the last time after %d, %s. "+
			"A script or program with an old password does this, and so do people behind a proxy from which someone else is guessing. "+
			"Find the cause and correct it, so that real guessing stands out. If you find none, treat it as guessing.", g.Times, g.User, g.Latest.Failures, namesTried(g.Latest.Names))
		out = append(out, fd)
	} else if g.Latest != g.Worst {
		out = append(out, c.finding(g, g.Latest, class+":"+g.Latest.Stamp))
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
func Past(checkID string) bool { return checkID == "L1" || checkID == "W11" || checkID == "W12" }
