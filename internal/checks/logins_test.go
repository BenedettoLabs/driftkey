package checks

import (
	"strconv"
	"strings"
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
	// With the account's own password guessed, that is reported as well.
	if got := run(once("10.0.0.1", try(60, 50, 0, 1)), once("10.0.0.1", try(60, 5, 40, 2))); len(got) != 2 || got[0].Severity != Critical || got[1].Severity != Medium {
		t.Errorf("both: %+v", got)
	}
}

func TestGuessedLoginAgain(t *testing.T) {
	day := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	type tr struct{ fails, names, own, day int }
	keys := func(addr string, shared bool, times, days, least int, worst, latest tr) string {
		try := func(x tr) collect.GuessTry {
			return collect.GuessTry{Failures: x.fails, Names: x.names, Own: x.own, At: day.AddDate(0, 0, x.day), Stamp: strconv.Itoa(x.day)}
		}
		s := ""
		for _, f := range (guessedLogin{}).Run(collect.Facts{Logins: &collect.LoginLog{Guessed: []collect.GuessedLogin{
			{User: "u", Address: addr, Shared: shared, Times: times, Days: days, Least: least, Worst: try(worst), Latest: try(latest)}}}}) {
			s += strings.TrimPrefix(f.Key, "L1:u:"+addr) + "=" + string(f.Severity) + " "
		}
		return s
	}
	const private, public = "10.0.0.5", "203.0.113.5"
	for _, c := range []struct{ name, got, want string }{
		{"a second attack", keys(private, false, 2, 2, 40, tr{500, 1, 500, 1}, tr{40, 1, 40, 2}), ":1=high :2=high "},
		{"every day", keys(private, false, 3, 3, 12, tr{14, 1, 14, 1}, tr{13, 1, 13, 3}), ":often:2026-12=medium "},
		{"many times a day", keys(private, false, 30, 1, 12, tr{12, 1, 12, 1}, tr{12, 1, 12, 1}), ":often:2026-12=medium "},
		{"every day, 60 failures", keys(public, false, 4, 4, 60, tr{61, 1, 61, 1}, tr{60, 1, 60, 4}), ":often:2026-12=critical "},
		{"attack before the habit", keys(private, false, 3, 3, 10, tr{45, 1, 45, 1}, tr{10, 1, 10, 3}), ":1=high :often:2026-12=medium "},
		{"attack after the habit", keys(private, false, 4, 4, 10, tr{45, 1, 45, 4}, tr{45, 1, 45, 4}), ":4=high "},
		{"root behind a noisy proxy", keys(private, false, 4, 4, 30, tr{300, 21, 10, 2}, tr{90, 21, 10, 4}), ":often:2026-12=critical "},
		{"attack on the account behind a habit", keys(private, false, 5, 5, 12, tr{5000, 31, 2000, 5}, tr{12, 1, 12, 5}), ":5=critical :often:2026-12=medium "},
		{"the same, and it is the latest", keys(private, false, 5, 5, 12, tr{5000, 31, 2000, 5}, tr{5000, 31, 2000, 5}), ":5=critical "},
		{"normal logins beside a broken client", keys(public, true, 14, 7, 10, tr{1441, 1, 0, 7}, tr{1441, 1, 0, 7}), ":others:often:2026-12=high "},
		{"spray from the internet", keys(public, true, 1, 1, 500, tr{500, 50, 0, 1}, tr{500, 50, 0, 1}), ":others:1=high "},
		{"spray again next month", keys(public, true, 1, 1, 500, tr{500, 50, 0, 38}, tr{500, 50, 0, 38}), ":others:38=high "},
	} {
		if c.got != c.want {
			t.Errorf("%s: got %s want %s", c.name, c.got, c.want)
		}
	}
	// A spray is not hidden by the account's own typos, before or after it.
	at := func(d int, x tr) collect.GuessedLogin {
		try := collect.GuessTry{Failures: x.fails, Names: x.names, Own: x.own, At: day.AddDate(0, 0, d), Stamp: strconv.Itoa(d)}
		return collect.GuessedLogin{User: "ann", Address: public, Shared: x.own < 5, Times: 1, Days: 1, Least: x.fails, Worst: try, Latest: try}
	}
	run := func(gs ...collect.GuessedLogin) int {
		return len(guessedLogin{}.Run(collect.Facts{Logins: &collect.LoginLog{Guessed: gs}}))
	}
	if a, b := run(at(0, tr{12, 1, 12, 0}), at(4, tr{500, 50, 0, 0})), run(at(4, tr{12, 1, 12, 0}), at(0, tr{500, 50, 0, 0})); a != 2 || b != 2 {
		t.Errorf("spray after typos: %d findings, before: %d", a, b)
	}
}

// Guessed logins that are not kept one by one are still told, once a month.
func TestGuessedLoginsLeftOut(t *testing.T) {
	try := collect.GuessTry{Failures: 12, Names: 1, Own: 12, At: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), Stamp: "s"}
	log := &collect.LoginLog{Guessed: []collect.GuessedLogin{{User: "ann", Address: "203.0.113.5", Times: 1, Days: 1, Least: 12, Worst: try, Latest: try}}, MoreGuessed: 70}
	got := guessedLogin{}.Run(collect.Facts{Logins: log})
	if len(got) != 2 || got[1].Severity != High || got[1].Key != "L1:more:2026-12" || got[1].Evidence["count"] != "70" {
		t.Errorf("got %+v", got)
	}
}
