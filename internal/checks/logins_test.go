package checks

import (
	"strconv"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestGuessedLogin(t *testing.T) {
	run := func(gs ...collect.GuessedLogin) []Finding {
		return guessedLogin{}.Run(collect.Facts{Logins: &collect.LoginLog{Guessed: gs}})
	}
	try := func(fails, names, own, at int) collect.GuessTry {
		return collect.GuessTry{Failures: fails, Names: names, Own: own, At: time.Unix(int64(1700000000+at), 0), Stamp: strconv.Itoa(at)}
	}
	once := func(addr string, tr collect.GuessTry) collect.GuessedLogin {
		return collect.GuessedLogin{User: "root", Address: addr, Shared: tr.Own < 5, Times: 1, Days: 1, Least: tr.Failures, Worst: tr, Latest: tr}
	}
	for _, c := range []struct {
		addr             string
		fails, name, own int
		want             Severity
	}{
		{"203.0.113.5", 12, 1, 12, Medium},
		{"203.0.113.5", 12, 2, 11, High},
		{"203.0.113.5", 30, 1, 30, High},
		{"203.0.113.5", 30, 5, 10, Critical},
		{"203.0.113.5", 30, -1, 10, Critical},
		{"203.0.113.5", 500, 1, 500, Critical},
		{"10.0.0.5", 500, 1, 500, High},
		{"10.0.0.5", 500, 50, 400, Critical},
		{"UNKNOWN", 500, 1, 500, High},
		{"203.0.113.5", 40, 40, 0, High}, // one password on many accounts
		{"172.17.0.1", 40, 40, 0, Medium},
		{"172.17.0.1", 60, 50, 1, Medium}, // one typo behind a noisy proxy
		{"172.17.0.1", 60, 50, 6, High},
	} {
		got := run(once(c.addr, try(c.fails, c.name, c.own, 1)))
		if len(got) != 1 || got[0].Severity != c.want {
			t.Errorf("%+v: %+v", c, got)
		}
	}
	// Failures alone, and logins alone, are nothing.
	for _, l := range []*collect.LoginLog{nil, {Failures: 100000, Addresses: 900, Logins: []collect.Login{{User: "ann", Address: "203.0.113.5", Method: "password", Count: 900}}}} {
		if got := (guessedLogin{}).Run(collect.Facts{Logins: l}); len(got) != 0 {
			t.Errorf("%+v: %+v", l, got)
		}
	}
	// Many people behind one proxy are one finding, whoever comes next.
	a, b := once("10.0.0.1", try(60, 50, 0, 1)), once("10.0.0.1", try(90, 50, 0, 2))
	b.User = "ann"
	if one, two := run(a), run(a, b); len(two) != 1 || one[0].Key != two[0].Key {
		t.Errorf("proxy: %+v", two)
	}
	// With the account's own password guessed, that is what counts.
	if got := run(once("10.0.0.1", try(60, 50, 0, 1)), once("10.0.0.1", try(60, 5, 40, 2))); len(got) != 1 || got[0].Severity != Critical {
		t.Errorf("both: %+v", got)
	}
}

func TestGuessedLoginAgain(t *testing.T) {
	keys := func(times, days, least int, worst, latest [2]int) string {
		tr := func(x [2]int) collect.GuessTry {
			return collect.GuessTry{Failures: x[0], Names: 1, Own: x[0], Stamp: strconv.Itoa(x[1])}
		}
		s := ""
		for _, f := range (guessedLogin{}).Run(collect.Facts{Logins: &collect.LoginLog{Guessed: []collect.GuessedLogin{
			{User: "u", Address: "10.0.0.5", Times: times, Days: days, Least: least, Worst: tr(worst), Latest: tr(latest)}}}}) {
			s += f.Key[len("L1:u:10.0.0.5"):] + string(f.Severity) + " "
		}
		return s
	}
	for _, c := range []struct{ got, want string }{
		// A second attack is a finding of its own.
		{keys(2, 2, 40, [2]int{500, 1}, [2]int{40, 2}), ":1high :2high "},
		// The same few failures every day, or many times a day, are one.
		{keys(3, 3, 12, [2]int{14, 1}, [2]int{12, 3}), ":oftenmedium "},
		{keys(4, 3, 12, [2]int{14, 1}, [2]int{13, 4}), ":oftenmedium "},
		{keys(30, 1, 12, [2]int{12, 1}, [2]int{12, 30}), ":oftenmedium "},
		// A real attack before or after the habit stands apart.
		{keys(3, 3, 10, [2]int{45, 1}, [2]int{10, 3}), ":1high :oftenmedium "},
		{keys(4, 4, 10, [2]int{45, 4}, [2]int{45, 4}), ":4high "},
	} {
		if c.got != c.want {
			t.Errorf("got %s want %s", c.got, c.want)
		}
	}
}
