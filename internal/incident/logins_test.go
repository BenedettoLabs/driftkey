package incident

import (
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestLoginsAround(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 12, 0, 0, 0, time.UTC) }
	login := func(user, addr, key string, first, last int) collect.Login {
		l := collect.Login{User: user, Address: addr, Method: "password", Key: key, Count: 1, First: day(first), Last: day(last)}
		if key != "" {
			l.Method = "publickey"
		}
		return l
	}
	inc := Incident{Events: []Event{
		{Signal: Signal{Target: "web", Source: "finding", Kind: "L1", Evidence: map[string]string{"user": "root", "address": "203.0.113.5"}}},
		{Signal: Signal{Target: "db", Source: "change", Kind: "sshkey", Evidence: map[string]string{"fingerprint": "SHA256:evil"}}},
		{Signal: Signal{Target: "web", Source: "finding", Kind: "P5", Evidence: map[string]string{"connection": "10.0.0.1:5 -> 198.51.100.7:443 (sh)"}}},
	}}
	log := collect.LoginLog{From: day(8), Logins: []collect.Login{
		login("ann", "192.0.2.1", "SHA256:ann", 8, 14),       // every day: ordinary
		login("bob", "192.0.2.2", "", 9, 9),                  // over before the window
		login("eve", "192.0.2.3", "", 13, 13),                // a new address
		login("ops", "192.0.2.1", "", 13, 13),                // a known address, other account
		login("root", "203.0.113.5", "", 13, 13),             // guessed
		login("svc", "192.0.2.9", "SHA256:evil", 15, 15),     // after, with the planted key
		login("web", "198.51.100.7", "SHA256:other", 13, 13), // where the shell connects to
		login("late", "192.0.2.8", "", 15, 15),               // after, nothing odd
	}}
	h := LoginsAround(inc, "web", day(12), day(14), log)
	var got []string
	for _, l := range h.Logins {
		got = append(got, l.User+":"+strings.Join(l.Why, "+"))
	}
	if s := strings.Join(got, " "); s != "root:guessed+address+new svc:key web:address+new eve:new ann: ops:" {
		t.Errorf("got %s", s)
	}
	// On the first scan nothing says which address is new, and all count.
	h = LoginsAround(inc, "web", time.Time{}, day(14), log)
	for _, l := range h.Logins {
		if strings.Contains(strings.Join(l.Why, " "), LoginNew) || l.User == "late" {
			t.Errorf("first scan: %+v", l)
		}
	}
	if len(h.Logins) != 7 {
		t.Errorf("first scan: %d logins", len(h.Logins))
	}
	// Neither when the log begins after the last scan.
	log.From = day(13)
	h = LoginsAround(inc, "web", day(12), day(14), log)
	for _, l := range h.Logins {
		if strings.Contains(strings.Join(l.Why, " "), LoginNew) {
			t.Errorf("short log: %+v", l)
		}
	}
}

func TestGuessedLoginLinksByAddress(t *testing.T) {
	at := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	incs, _ := Build([]Signal{
		{Target: "web", Source: "finding", Kind: "L1", Key: "a", Severity: "high", Seen: at, Evidence: map[string]string{"user": "root", "address": "203.0.113.5"}},
		{Target: "db", Source: "finding", Kind: "P5", Key: "b", Severity: "critical", Seen: at, Evidence: map[string]string{"connection": "10.0.0.1:5 -> 203.0.113.5:443 (sh)"}},
	}, 2)
	if len(incs) != 1 || len(incs[0].Hosts) != 2 {
		t.Errorf("got %+v", incs)
	}
}
