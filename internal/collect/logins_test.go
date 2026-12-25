package collect

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseLogins(t *testing.T) {
	log, err := ParseLogins([]byte("from\t1700000000\n" +
		"login\tann\t192.0.2.1\tpublickey\tSHA256:x\t3\t1700000100\t1700000300\n" +
		"login\troot\t::ffff:203.0.113.5\tpassword\t\t1\t1700000900\t1700000900\n" +
		"login\tbad\t192.0.2.1\tpassword\t\t-1\t1\t2\n" + "login\tbad\n" + "login\tbad\t1.1.1.1\tpassword\t\t1\tx\ty\n" +
		"login\tbad\t1.1.1.1\tpassword\t\t1\t1700000900\t1700000100\n" +
		"guess\troot\t203.0.113.5\tpassword\t0\t2\t1\t12\t40\t-1\t30\t1700000500\t1700000800\t1700000900\tDec 1 10:00:00\t12\t1\t12\t1700000500\t1700000800\t1700000950\tDec 1 10:00:50\n" + "guess\troot\n" +
		"fails\t44\t2\n#END\n"))
	if err != nil || log.From.Unix() != 1700000000 || log.Failures != 44 || log.Addresses != 2 {
		t.Fatalf("%v %+v", err, log)
	}
	if len(log.Logins) != 2 || log.Logins[0].User != "root" || log.Logins[0].Address != "203.0.113.5" || log.Logins[1].Key != "SHA256:x" || log.Logins[1].Count != 3 {
		t.Errorf("logins: %+v", log.Logins)
	}
	if g := log.Guessed; len(g) != 1 || g[0].Times != 2 || g[0].Worst.Failures != 40 || g[0].Worst.Names != -1 || g[0].Worst.Own != 30 || g[0].Latest.At.Unix() != 1700000950 {
		t.Errorf("guessed: %+v", log.Guessed)
	}
	for _, out := range []string{"#SKIP perm\n#END\n", "#SKIP nolog\n#END\n", "#CAP\n#END\n"} {
		if log, err := ParseLogins([]byte(out)); err != nil || log.Note == "" {
			t.Errorf("%q: %v %+v", out, err, log)
		}
	}
	if _, err := ParseLogins([]byte("from\t1\n")); err == nil {
		t.Error("an answer cut short is no error")
	}
	var b strings.Builder
	for i := range maxLogins + 5 {
		fmt.Fprintf(&b, "login\tu%d\t192.0.2.1\tpassword\t\t1\t%d\t%d\n", i, 1700000000+i, 1700000000+i)
	}
	log, _ = ParseLogins([]byte(b.String() + "#END\n"))
	if len(log.Logins) != maxLogins || log.Logins[0].User != fmt.Sprintf("u%d", maxLogins+4) || log.Note == "" {
		t.Errorf("cap: %d %+v %q", len(log.Logins), log.Logins[0], log.Note)
	}
}

// A log full of made-up guessing must not turn into thousands of alerts, nor
// push out the login that matters.
func TestParseLoginsKeepsFewGuesses(t *testing.T) {
	var b strings.Builder
	guess := func(user string, own, at int) {
		try := fmt.Sprintf("%d\t1\t%d\t1700000000\t%d\t%d\tstamp", own, own, at, at)
		fmt.Fprintf(&b, "guess\t%s\t203.0.113.5\tpassword\t0\t1\t1\t%d\t%s\t%s\n", user, own, try, try)
	}
	guess("worst", 400, 1700000001)
	for i := range 3000 {
		guess(fmt.Sprintf("u%d", i), 10, 1700000100+i)
	}
	log, err := ParseLogins([]byte(b.String() + "#END\n"))
	if err != nil || len(log.Guessed) != maxGuessed || log.MoreGuessed != 3001-maxGuessed {
		t.Fatalf("%v: kept %d, left out %d", err, len(log.Guessed), log.MoreGuessed)
	}
	if log.Guessed[0].User != "worst" || log.Guessed[maxGuessed-1].User != "u2999" {
		t.Errorf("kept %s to %s", log.Guessed[0].User, log.Guessed[maxGuessed-1].User)
	}
}
