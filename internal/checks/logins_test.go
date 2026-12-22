package checks

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestGuessedLogin(t *testing.T) {
	for _, c := range []struct {
		addr        string
		fails, name int
		want        Severity
	}{
		{"203.0.113.5", 12, 1, Medium},
		{"203.0.113.5", 12, 2, High},
		{"203.0.113.5", 30, 1, High},
		{"203.0.113.5", 30, 5, Critical},
		{"203.0.113.5", 500, 1, Critical},
		{"10.0.0.5", 500, 1, High},
		{"10.0.0.5", 500, 50, Critical},
		{"UNKNOWN", 500, 1, High},
	} {
		got := guessedLogin{}.Run(collect.Facts{Logins: &collect.LoginLog{Guessed: []collect.GuessedLogin{{User: "root", Address: c.addr, Failures: c.fails, Names: c.name, Stamp: "s"}}}})
		if len(got) != 1 || got[0].Severity != c.want || got[0].Key != "L1:root:"+c.addr+":s" {
			t.Errorf("%+v: %+v", c, got)
		}
	}
	// Failures alone, and logins alone, are nothing.
	for _, l := range []*collect.LoginLog{nil, {Failures: 100000, Addresses: 900, Logins: []collect.Login{{User: "ann", Address: "203.0.113.5", Method: "password", Count: 900}}}} {
		if got := (guessedLogin{}).Run(collect.Facts{Logins: l}); len(got) != 0 {
			t.Errorf("%+v: %+v", l, got)
		}
	}
}
