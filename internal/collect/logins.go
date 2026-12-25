package collect

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// maxLogins bounds the logins kept of one scan, the latest first.
const maxLogins = 500

// maxGuessed bounds the guessed logins kept of one scan: half of them those
// with the most failures for the account that got in, the others the latest.
const maxGuessed = 50

// loginTime is how long reading the log may take.
const loginTime = 30 * time.Second

// LoginLog sums up what the SSH server logged in the 7 days before the scan.
type LoginLog struct {
	// From is the time of the first line read. The log says nothing about
	// what came before it.
	From time.Time `json:"from,omitzero"`
	// Note says why there is nothing, or that something is missing.
	Note   string  `json:"note,omitempty"`
	Logins []Login `json:"logins,omitempty"`
	// Guessed lists logins with a password after many wrong ones.
	Guessed []GuessedLogin `json:"guessed,omitempty"`
	// MoreGuessed counts those left out.
	MoreGuessed int `json:"more_guessed,omitempty"`
	// Failures counts wrong passwords, from Addresses addresses.
	Failures  int `json:"failures,omitempty"`
	Addresses int `json:"addresses,omitempty"`
}

// Login is every login of one account, from one address, in the same way.
type Login struct {
	User    string    `json:"user"`
	Address string    `json:"address"`
	Method  string    `json:"method"`        // "password", "publickey", ...
	Key     string    `json:"key,omitempty"` // fingerprint of the key used
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// GuessedLogin sums up the logins of one account with a password, from one
// address that had just tried 10 or more wrong ones.
type GuessedLogin struct {
	User    string `json:"user"`
	Address string `json:"address"`
	Method  string `json:"method"`
	// Shared says the wrong passwords were mostly for other accounts.
	Shared bool `json:"shared,omitempty"`
	Times  int  `json:"times"`
	Days   int  `json:"days"`
	Least  int  `json:"least"` // the fewest failures before one of them
	// Worst had the most failures, Latest was the last. They may be the same.
	Worst  GuessTry `json:"worst"`
	Latest GuessTry `json:"latest"`
}

// GuessTry is one login and the failures before it.
type GuessTry struct {
	Failures int       `json:"failures"`
	Names    int       `json:"names"` // account names tried; -1 when not known
	Own      int       `json:"own"`   // failures for the account that got in
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	At       time.Time `json:"at"`
	// Stamp is the login's time as the log has it.
	Stamp string `json:"stamp"`
}

// SSHLogins reads who logged in over SSH. That the log cannot be read or that
// there is none is a note, not an error: a login is over, so nothing depends
// on a later scan seeing it again.
func SSHLogins(ctx context.Context, t transport.Transport) (*LoginLog, error) {
	// A log full of failures must not use up the time of the other steps.
	short, cancel := context.WithTimeout(ctx, loginTime)
	defer cancel()
	out, err := runOK(short, t, transport.Logins())
	if short.Err() != nil && ctx.Err() == nil && out == nil {
		return &LoginLog{Note: "reading the SSH log took too long"}, nil
	}
	if out == nil {
		return nil, err
	}
	log, perr := ParseLogins(out)
	return log, errors.Join(err, perr)
}

// ParseLogins parses the output of the script. Lines that do not fit are
// skipped.
func ParseLogins(out []byte) (*LoginLog, error) {
	log := &LoginLog{}
	ended := false
	eachLine(out, func(line string) bool {
		f := strings.Split(line, "\t")
		switch {
		case line == "#SKIP perm":
			log.Note = "the SSH log can only be read with root"
		case line == "#SKIP nolog":
			log.Note = "no SSH log was found on the host"
		case line == "#CAP":
			log.Note = "the SSH log was too long to count everything"
		case line == "#YEAR":
			log.Note = "the SSH log has no years and is out of order, so some logins may be a year older"
		case line == "#END":
			ended = true
			return false
		case f[0] == "from" && len(f) == 2:
			log.From = unixTime(f[1])
		case f[0] == "fails" && len(f) == 3:
			log.Failures, log.Addresses = count(f[1]), count(f[2])
		case f[0] == "login" && len(f) == 8 && len(log.Logins) < maxRecords:
			l := Login{User: clean(f[1]), Address: address(f[2]), Method: clean(f[3]), Key: clean(f[4]),
				Count: count(f[5]), First: unixTime(f[6]), Last: unixTime(f[7])}
			if l.User != "" && l.Address != "" && l.Count > 0 && !l.First.IsZero() && !l.Last.Before(l.First) {
				log.Logins = append(log.Logins, l)
			}
		case f[0] == "guess" && len(f) == 22 && len(log.Guessed) < maxRecords:
			g := GuessedLogin{User: clean(f[1]), Address: address(f[2]), Method: clean(f[3]), Shared: f[4] == "1",
				Times: count(f[5]), Days: count(f[6]), Least: count(f[7]), Worst: guessTry(f[8:15]), Latest: guessTry(f[15:22])}
			if g.User != "" && g.Address != "" && g.Times > 0 && !g.Worst.At.IsZero() && !g.Latest.At.IsZero() {
				log.Guessed = append(log.Guessed, g)
			}
		}
		return true
	})
	if n := len(log.Guessed) - maxGuessed; n > 0 {
		log.Guessed, log.MoreGuessed = keepGuessed(log.Guessed), n
	}
	slices.SortStableFunc(log.Guessed, func(a, b GuessedLogin) int {
		if c := a.Latest.At.Compare(b.Latest.At); c != 0 {
			return c
		}
		return strings.Compare(a.User+"\x00"+a.Address, b.User+"\x00"+b.Address)
	})
	slices.SortStableFunc(log.Logins, func(a, b Login) int {
		if c := b.Last.Compare(a.Last); c != 0 {
			return c
		}
		return strings.Compare(a.User+"\x00"+a.Address+"\x00"+a.Key, b.User+"\x00"+b.Address+"\x00"+b.Key)
	})
	if len(log.Logins) > maxLogins {
		log.Logins = log.Logins[:maxLogins]
		log.Note = "too many different logins; only the latest are kept"
	}
	if !ended {
		return log, errors.New("reading the SSH log did not finish")
	}
	return log, nil
}

func keepGuessed(gs []GuessedLogin) []GuessedLogin {
	name := func(a, b GuessedLogin) int {
		return strings.Compare(a.User+"\x00"+a.Address, b.User+"\x00"+b.Address)
	}
	slices.SortStableFunc(gs, func(a, b GuessedLogin) int {
		return cmp.Or(cmp.Compare(b.Worst.Own, a.Worst.Own), cmp.Compare(b.Worst.Failures, a.Worst.Failures), name(a, b))
	})
	rest := gs[maxGuessed/2:]
	slices.SortStableFunc(rest, func(a, b GuessedLogin) int {
		return cmp.Or(b.Latest.At.Compare(a.Latest.At), name(a, b))
	})
	return gs[:maxGuessed]
}

func guessTry(f []string) GuessTry {
	return GuessTry{Failures: count(f[0]), Names: orUnknown(f[1]), Own: count(f[2]), From: unixTime(f[3]), To: unixTime(f[4]), At: unixTime(f[5]), Stamp: clean(f[6])}
}

func orUnknown(s string) int {
	if s == "-1" {
		return -1
	}
	return count(s)
}

func count(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// address keeps an IP address in its usual form, and any other name (a host
// name, or UNKNOWN for a connection that is none over the network) as text.
func address(s string) string {
	if ip := net.ParseIP(strings.SplitN(s, "%", 2)[0]); ip != nil {
		return ip.String()
	}
	return clean(s)
}
