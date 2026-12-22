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

func (c guessedLogin) Run(f collect.Facts) []Finding {
	if f.Logins == nil {
		return nil
	}
	var out []Finding
	for _, g := range f.Logins.Guessed {
		names := "one account name"
		if g.Names > 1 {
			names = strconv.Itoa(g.Names) + " account names"
			if g.Names >= 50 {
				names = "50 or more account names"
			}
		}
		fd := Finding{CheckID: c.ID(), Technique: c.Technique(), Severity: High,
			Title: "Someone logged in as " + g.User + " from " + g.Address + " after many wrong passwords",
			Detail: fmt.Sprintf("This address tried %d wrong passwords, for %s, and then logged in with a password. Someone who guesses passwords until one works leaves this trace. "+
				"So does a script with an old password that was then corrected, or a security scanner you run yourself.", g.Failures, names),
			Evidence: map[string]string{"user": g.User, "address": g.Address, "method": g.Method, "failures": strconv.Itoa(g.Failures), "names_tried": strconv.Itoa(g.Names),
				"first_failure": g.From.Format(time.RFC3339), "last_failure": g.To.Format(time.RFC3339), "login": g.At.Format(time.RFC3339)},
			Key: "L1:" + g.User + ":" + g.Address + ":" + g.Stamp,
		}
		ip := net.ParseIP(g.Address)
		public := ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
		switch {
		case g.Failures >= 20 && g.Names >= 3, g.Failures >= 50 && public:
			fd.Severity = Critical
		case g.Failures < 20 && g.Names <= 1:
			// Could still be a person who forgot theirs.
			fd.Severity = Medium
		}
		out = append(out, fd)
	}
	return out
}

// Past reports a check whose findings are about something that happened, not
// about something that is on the host. No later scan can show them gone.
func Past(checkID string) bool { return checkID == "L1" }
