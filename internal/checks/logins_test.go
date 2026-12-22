package checks

import (
	"strconv"
	"strings"
	"testing"
	"time"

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
		got := guessedLogin{}.Run(collect.Facts{Logins: &collect.LoginLog{Guessed: []collect.GuessedLogin{{User: "root", Address: c.addr, Failures: c.fails, Names: c.name, Own: 5, Stamp: "s"}}}})
		if len(got) != 1 || got[0].Severity != c.want || got[0].Key != "L1:root:"+c.addr+":s" {
			t.Errorf("%+v: %+v", c, got)
		}
	}
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	g := func(day, fails, names, own int, addr string) collect.GuessedLogin {
		return collect.GuessedLogin{User: "ann", Address: addr, Failures: fails, Names: names, Own: own, At: at.AddDate(0, 0, day), Stamp: strconv.Itoa(day)}
	}
	run := func(gs ...collect.GuessedLogin) []Finding {
		return guessedLogin{}.Run(collect.Facts{Logins: &collect.LoginLog{Guessed: gs}})
	}
	// Someone else behind the same address was guessing.
	if got := run(g(0, 40, 40, 0, "172.17.0.1")); got[0].Severity != Medium {
		t.Errorf("shared private address: %+v", got)
	}
	if got := run(g(0, 40, 40, 0, "203.0.113.5")); got[0].Severity != High {
		t.Errorf("one password on many accounts: %+v", got)
	}
	if got := run(g(0, 40, -1, -1, "203.0.113.5")); got[0].Severity != Critical || strings.Contains(got[0].Detail, "one account") {
		t.Errorf("unknown names: %+v", got)
	}
	// Every day the same is one finding whose key does not move.
	a := run(g(0, 12, 1, 12, "10.0.0.5"), g(1, 12, 1, 12, "10.0.0.5"), g(2, 12, 1, 12, "10.0.0.5"))
	b := run(g(1, 12, 1, 12, "10.0.0.5"), g(2, 12, 1, 12, "10.0.0.5"), g(3, 14, 1, 14, "10.0.0.5"))
	if len(a) != 1 || len(b) != 1 || a[0].Key != b[0].Key {
		t.Errorf("habit: %+v %+v", a, b)
	}
	// An attack from there still stands apart, as does a second one.
	if got := run(g(0, 12, 1, 12, "10.0.0.5"), g(1, 12, 1, 12, "10.0.0.5"), g(2, 12, 1, 12, "10.0.0.5"), g(3, 500, 1, 500, "10.0.0.5")); len(got) != 2 {
		t.Errorf("attack beside a habit: %+v", got)
	}
	if got := run(g(0, 12, 1, 12, "10.0.0.5"), g(2, 500, 9, 400, "10.0.0.5")); len(got) != 2 || got[0].Key == got[1].Key {
		t.Errorf("two attacks: %+v", got)
	}
	// Failures alone, and logins alone, are nothing.
	for _, l := range []*collect.LoginLog{nil, {Failures: 100000, Addresses: 900, Logins: []collect.Login{{User: "ann", Address: "203.0.113.5", Method: "password", Count: 900}}}} {
		if got := (guessedLogin{}).Run(collect.Facts{Logins: l}); len(got) != 0 {
			t.Errorf("%+v: %+v", l, got)
		}
	}
}
