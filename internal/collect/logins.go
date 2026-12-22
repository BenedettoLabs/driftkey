package collect

import (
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

// GuessedLogin is a login with a password from an address that had just tried
// many wrong ones.
type GuessedLogin struct {
	User     string    `json:"user"`
	Address  string    `json:"address"`
	Method   string    `json:"method"`
	Failures int       `json:"failures"`
	Names    int       `json:"names"` // account names tried, counted up to 50; -1 when not known
	Own      int       `json:"own"`   // failures for this account; -1 when not known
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
		case f[0] == "guess" && len(f) == 11 && len(log.Guessed) < 200:
			g := GuessedLogin{User: clean(f[1]), Address: address(f[2]), Method: clean(f[3]), Failures: count(f[4]), Names: orUnknown(f[5]), Own: orUnknown(f[10]),
				From: unixTime(f[6]), To: unixTime(f[7]), At: unixTime(f[8]), Stamp: clean(f[9])}
			if g.User != "" && g.Address != "" && g.Failures > 0 && !g.At.IsZero() {
				log.Guessed = append(log.Guessed, g)
			}
		}
		return true
	})
	slices.SortStableFunc(log.Guessed, func(a, b GuessedLogin) int { return a.At.Compare(b.At) })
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
