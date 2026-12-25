package incident

import (
	"net"
	"slices"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// MaxLogins is the most logins shown per host of an incident.
const MaxLogins = 20

// clockSlack allows for a host clock that is a little off, and for a log
// without time zones around a change to or from summer time.
const clockSlack = 65 * time.Minute

// Reasons a login stands out, strongest first.
const (
	LoginGuessed = "guessed" // after many wrong passwords
	LoginKey     = "key"     // with an SSH key that is part of the incident
	LoginAddress = "address" // from an address that is part of the incident
	LoginNew     = "new"     // the first from its address since the log begins
)

// LoginReasons says each reason in words.
var LoginReasons = map[string]string{
	LoginGuessed: "after many wrong passwords",
	LoginKey:     "with an SSH key from this incident",
	LoginAddress: "from an address in this incident",
	LoginNew:     "first login from this address in the log",
}

// LoginRow is one way someone logged in to a host around an incident.
type LoginRow struct {
	collect.Login
	Why []string `json:"why,omitempty"`
}

// HostLogins are the SSH logins on one host that may explain an incident: any
// between the last scan without it and the first scan that saw it.
type HostLogins struct {
	Target string `json:"target"`
	// After and Before bound when it happened. After is zero when Driftkey's
	// first scan already saw it.
	After  time.Time `json:"after,omitzero"`
	Before time.Time `json:"before"`
	// LogFrom is where the host's log begins.
	LogFrom time.Time  `json:"log_from,omitzero"`
	Note    string     `json:"note,omitempty"`
	Logins  []LoginRow `json:"logins"`
	Omitted int        `json:"omitted,omitempty"`
	// Failures counts the wrong passwords in the log, from Addresses
	// addresses.
	Failures  int `json:"failures,omitempty"`
	Addresses int `json:"addresses,omitempty"`
}

// LoginsAround picks the logins of a host's log that matter to an incident,
// those that stand out first.
func LoginsAround(inc Incident, target string, after, before time.Time, log collect.LoginLog) HostLogins {
	out := HostLogins{Target: target, After: after, Before: before, LogFrom: log.From, Note: log.Note, Failures: log.Failures, Addresses: log.Addresses, Logins: []LoginRow{}}
	keys, addrs, guessed := map[string]bool{}, map[string]bool{}, map[[2]string]bool{}
	for _, e := range inc.Members() {
		if e.Source == "finding" && e.Kind == "L1" {
			if e.Target == target {
				for _, u := range append(strings.Split(e.Evidence["users"], ", "), e.Evidence["user"]) {
					guessed[[2]string{u, e.Evidence["address"]}] = true
				}
			}
		}
		for _, c := range Clues(e.Signal) {
			switch c.Type {
			case ClueSSHKey:
				keys[c.Value] = true
			case ClueAddress:
				addrs[c.Value] = true
			}
		}
		// The key of a detection comes from the item it is about.
		if fp := e.Evidence["fingerprint"]; fp != "" {
			keys[fp] = true
		}
	}
	// Whether an address is new can only be told when the log goes back
	// beyond the time in question.
	known := map[string]bool{}
	for _, l := range log.Logins {
		if !l.First.After(after) {
			known[l.Address] = true
		}
	}
	canTell := !after.IsZero() && !log.From.IsZero() && log.From.Before(after)
	for _, l := range log.Logins {
		var why []string
		if guessed[[2]string{l.User, l.Address}] && l.Method != "publickey" {
			why = append(why, LoginGuessed)
		}
		if l.Key != "" && keys[l.Key] {
			why = append(why, LoginKey)
		}
		if net.ParseIP(l.Address) != nil && addrs[l.Address] {
			why = append(why, LoginAddress)
		}
		inWindow := !l.Last.Before(after.Add(-clockSlack)) && !l.First.After(before.Add(clockSlack))
		if !inWindow && len(why) == 0 {
			continue
		}
		if canTell && inWindow && !known[l.Address] && net.ParseIP(l.Address) != nil {
			why = append(why, LoginNew)
		}
		out.Logins = append(out.Logins, LoginRow{Login: l, Why: why})
	}
	rank := func(r LoginRow) int {
		if len(r.Why) == 0 {
			return 9
		}
		return slices.Index([]string{LoginGuessed, LoginKey, LoginAddress, LoginNew}, r.Why[0])
	}
	slices.SortStableFunc(out.Logins, func(a, b LoginRow) int {
		if c := rank(a) - rank(b); c != 0 {
			return c
		}
		return b.Last.Compare(a.Last)
	})
	if n := len(out.Logins); n > MaxLogins {
		out.Logins, out.Omitted = out.Logins[:MaxLogins], n-MaxLogins
	}
	return out
}
