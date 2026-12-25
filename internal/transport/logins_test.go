package transport

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// runLogins runs the script on a made-up /var/log. A journal, when given, is
// what journalctl prints.
func runLogins(t *testing.T, files map[string]string, journal string) string {
	t.Helper()
	root, bin := t.TempDir(), t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, "var/log", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if journal != "" {
		if err := os.MkdirAll(filepath.Join(root, "var/log/journal"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "lines"), []byte(journal), 0o644); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\ncat " + filepath.Join(bin, "lines") + "\n"
	if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(loginsScript, "\nH=\n", "\nH="+root+"\n", 1)
	cmd := exec.Command("sh", "-c", body)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TZ=America/New_York")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return string(out)
}

func failures(at time.Time, layout func(time.Time) string, user, addr string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%s web sshd[7]: Failed password for %s from %s port 40%d ssh2\n", layout(at.Add(time.Duration(i)*time.Second)), user, addr, i)
	}
	return b.String()
}

func TestLoginsScriptFormats(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	at := time.Now().Add(-26 * time.Hour).Truncate(time.Second)
	layouts := map[string]func(time.Time) string{
		"epoch":  func(x time.Time) string { return fmt.Sprintf("%d.123456", x.Unix()) },
		"syslog": func(x time.Time) string { return x.In(ny).Format("Jan _2 15:04:05") },
		"iso":    func(x time.Time) string { return x.In(ny).Format("2006-01-02T15:04:05.000000-07:00") },
		"utc":    func(x time.Time) string { return x.UTC().Format("2006-01-02T15:04:05Z") },
	}
	for name, l := range layouts {
		log := l(at.Add(-30*24*time.Hour)) + " web sshd[1]: Accepted password for old from 192.0.2.9 port 1 ssh2\n" +
			failures(at, l, "invalid user admin", "203.0.113.5", 6) + failures(at.Add(10*time.Second), l, "root", "203.0.113.5", 6) +
			l(at.Add(time.Minute)) + " web sshd-session[9]: Accepted password for root from 203.0.113.5 port 5 ssh2\n" +
			l(at.Add(2*time.Minute)) + " web auth.info sshd-session.pam[9]: Accepted publickey for ann from 2001:db8::7 port 5 ssh2: ED25519 SHA256:abc/+\n" +
			l(at.Add(3*time.Minute)) + " web sshd[9]: Accepted publickey for ann from 2001:db8::7 port 6 ssh2: ED25519 SHA256:abc/+\n"
		out := ""
		if name == "epoch" {
			out = runLogins(t, nil, log)
		} else {
			out = runLogins(t, map[string]string{"auth.log": log}, "")
		}
		u := at.Unix()
		for _, want := range []string{
			fmt.Sprintf("from\t%d\n", u),
			fmt.Sprintf("login\troot\t203.0.113.5\tpassword\t\t1\t%d\t%d\n", u+60, u+60),
			fmt.Sprintf("login\tann\t2001:db8::7\tpublickey\tSHA256:abc/+\t2\t%d\t%d\n", u+120, u+180),
			fmt.Sprintf("guess\troot\t203.0.113.5\tpassword\t0\t1\t1\t12\t12\t2\t6\t%d\t%d\t%d\t", u, u+15, u+60),
			"fails\t12\t1\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in\n%s", name, want, out)
			}
		}
		if strings.Contains(out, "old") || !strings.HasSuffix(out, "#END\n") {
			t.Errorf("%s:\n%s", name, out)
		}
	}
}

func TestLoginsScriptGuesses(t *testing.T) {
	l := func(x time.Time) string { return fmt.Sprintf("%d.1", x.Unix()) }
	at := time.Now().Add(-48 * time.Hour)
	ok := func(after time.Duration, how, addr string) string {
		return l(at.Add(after)) + " h sshd[1]: Accepted " + how + " for ann from " + addr + " port 1 ssh2\n"
	}
	many := failures(at, l, "ann", "203.0.113.5", 12)
	for name, c := range map[string]struct {
		log   string
		guess bool
	}{
		"guessed":                 {many + ok(time.Minute, "password", "203.0.113.5"), true},
		"keyboard-interactive":    {many + ok(time.Minute, "keyboard-interactive/pam", "203.0.113.5"), true},
		"a key is not guessed":    {many + ok(time.Minute, "publickey", "203.0.113.5"), false},
		"another address":         {many + ok(time.Minute, "password", "203.0.113.6"), false},
		"a day later":             {many + ok(24*time.Hour, "password", "203.0.113.5"), false},
		"a few typos":             {failures(at, l, "ann", "203.0.113.5", 9) + ok(time.Minute, "password", "203.0.113.5"), false},
		"typos on different days": {failures(at, l, "ann", "203.0.113.5", 6) + failures(at.Add(20*time.Hour), l, "ann", "203.0.113.5", 6) + ok(21*time.Hour, "password", "203.0.113.5"), false},
		"repeated lines": {l(at) + " h sshd[1]: message repeated 14 times: [ Failed password for ann from 203.0.113.5 port 9 ssh2]\n" +
			ok(time.Minute, "password", "203.0.113.5"), true},
		// The user name is the attacker's text and must not move the address.
		"address in the name":    {failures(at, l, "invalid user x from 198.51.100.1 port 1 ssh2", "203.0.113.5", 12) + ok(time.Minute, "password", "198.51.100.1"), false},
		"own account between":    {strings.Repeat(failures(at, l, "root", "203.0.113.5", 9)+ok(10*time.Second, "password", "203.0.113.5"), 3), true},
		"typos of many people":   {failures(at, l, "ann", "203.0.113.5", 6) + ok(8*time.Second, "password", "203.0.113.5") + failures(at.Add(9*time.Second), l, "ann", "203.0.113.5", 6) + ok(20*time.Second, "password", "203.0.113.5"), false},
		"a line that quotes one": {strings.ReplaceAll(many, "sshd", "sudo: COMMAND=x sshd") + ok(time.Minute, "password", "203.0.113.5"), false},
		"another program":        {strings.ReplaceAll(many, "sshd", "notsshd") + ok(time.Minute, "password", "203.0.113.5"), false},
	} {
		if out := runLogins(t, nil, c.log); strings.Contains(out, "guess\t") != c.guess {
			t.Errorf("%s: guess is not %v in\n%s", name, c.guess, out)
		}
	}
}

func TestLoginsScriptFiles(t *testing.T) {
	at := time.Now().Add(-time.Hour)
	l := func(x time.Time) string { return x.UTC().Format("2006-01-02T15:04:05Z") }
	line := func(user string) string {
		return l(at) + " h sshd[1]: Accepted password for " + user + " from 192.0.2.1 port 1 ssh2\n"
	}
	// The newest rotated file counts too, compressed ones do not.
	out := runLogins(t, map[string]string{"secure": line("now"), "secure-20250101": line("older"), "secure-20260101": line("last"), "secure-20260202.gz": line("zipped"), "messages": line("other")}, "")
	for user, want := range map[string]bool{"now": true, "last": true, "older": false, "zipped": false, "other": false} {
		if strings.Contains(out, "login\t"+user+"\t") != want {
			t.Errorf("%s: want %v in\n%s", user, want, out)
		}
	}
	// An empty journal falls back to the files.
	out = runLogins(t, map[string]string{"auth.log": line("now"), "journal/x": ""}, "")
	if !strings.Contains(out, "login\tnow\t") {
		t.Errorf("no fallback:\n%s", out)
	}
	if out = runLogins(t, nil, ""); out != "#SKIP perm\n#END\n" && out != "#SKIP nolog\n#END\n" {
		t.Errorf("no log:\n%s", out)
	}
	// Tabs and control characters cannot make up a field or a line.
	out = runLogins(t, nil, fmt.Sprintf("%d h sshd[1]: Accepted password for a\tb\x01 from 192.0.2.1 port 1 ssh2\n", at.Unix()))
	if strings.Count(out, "login\t") != 1 || strings.Contains(out, "\x01") {
		t.Errorf("control characters:\n%q", out)
	}
}

func TestLoginsScriptAddressFlood(t *testing.T) {
	var b strings.Builder
	at := time.Now().Add(-48 * time.Hour).Unix()
	for i := range 200000 {
		i %= 20000
		fmt.Fprintf(&b, "%d h sshd[1]: Failed password for x from 10.%d.%d.%d port 1 ssh2\n", at, i>>16, i>>8&255, i&255)
	}
	for i := range 12 {
		fmt.Fprintf(&b, "%d h sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2\n", at+int64(i))
	}
	fmt.Fprintf(&b, "%d h sshd[1]: Accepted password for x from 203.0.113.5 port 1 ssh2\n", at+20)
	if out := runLogins(t, nil, b.String()); !strings.Contains(out, "guess\tx\t203.0.113.5\t") || !strings.Contains(out, "#CAP\n") {
		t.Errorf("got\n%s", out)
	}
}

// guesses gives "user shared times days least worst latest" of each guess line.
func guesses(out string) string {
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(line, "\t"); f[0] == "guess" {
			got = append(got, strings.Join([]string{f[1], f[4], f[5], f[6], f[7], f[8], f[15]}, " "))
		}
	}
	sort.Strings(got)
	return strings.Join(got, "; ")
}

func TestLoginsScriptSums(t *testing.T) {
	l := func(x time.Time) string { return fmt.Sprintf("%d.1", x.Unix()) }
	noon := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -6).Add(12 * time.Hour)
	try := func(at time.Time, user string, n int, who string) string {
		return failures(at, l, user, "203.0.113.5", n) + l(at.Add(10*time.Minute)) + " h sshd[1]: Accepted password for " + who + " from 203.0.113.5 port 1 ssh2\n"
	}
	day := func(d int) time.Time { return noon.AddDate(0, 0, d) }
	flush := try(day(0), "root", 500, "root")
	for i := range 210 {
		flush += try(day(1).Add(time.Duration(i)*time.Minute), "me", 10, "me")
	}
	for name, c := range map[string]struct{ log, want string }{
		"two attacks":                   {try(day(0), "root", 10, "root") + try(day(4), "root", 300, "root"), "root 0 2 2 10 300 300"},
		"every day":                     {try(day(0), "ann", 12, "ann") + try(day(1), "ann", 14, "ann") + try(day(2), "ann", 13, "ann"), "ann 0 3 3 12 14 13"},
		"someone else got in":           {try(day(0), "invalid user x", 12, "ann"), "ann 1 1 1 12 12 12"},
		"own login in between":          {failures(day(0), l, "root", "203.0.113.5", 10) + try(day(0).Add(time.Minute), "me", 0, "me") + try(day(0).Add(time.Hour), "root", 9, "root"), "me 1 1 1 10 10 10; root 0 1 1 19 19 19"},
		"a stray failure of another":    {failures(day(0), l, "bob", "203.0.113.5", 1) + try(day(0).Add(time.Minute), "ann", 0, "ann") + try(day(1), "ann", 12, "ann") + try(day(2), "ann", 12, "ann"), "ann 0 2 2 12 12 12"},
		"others cannot flush it":        {flush, "me 0 210 1 10 10 10; root 0 1 1 500 500 500"},
		"an old line forged in between": {try(day(0), "root", 500, "root") + l(day(-9)) + " h eve: sshd\n", "root 0 1 1 500 500 500"},
	} {
		if got := guesses(runLogins(t, nil, c.log)); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
	out := runLogins(t, nil, failures(day(0), l, "bob", "203.0.113.5", 1)+try(day(0).Add(time.Minute), "ann", 0, "ann")+try(day(1), "ann", 12, "ann"))
	if !strings.Contains(out, "\t12\t12\t1\t12\t") {
		t.Errorf("names after a stray failure:\n%s", out)
	}
	// The account that got in is counted however many names were tried.
	names := ""
	for i := range 80 {
		names += failures(day(0), l, fmt.Sprintf("invalid user n%d", i), "203.0.113.5", 1)
	}
	if got := runLogins(t, nil, names+try(day(0).Add(time.Minute), "root", 20, "root")); !strings.Contains(got, "\t0\t1\t1\t100\t100\t51\t20\t") {
		t.Errorf("many names:\n%s", got)
	}
}

func TestLoginsScriptNoYear(t *testing.T) {
	in := func(user string, days int) string {
		return time.Now().Add(-time.Duration(days)*24*time.Hour).Format("Jan _2 15:04:05") + " h sshd[1]: Accepted password for " + user + " from 192.0.2.1 port 1 ssh2\n"
	}
	// Without a year only the order tells that the first may be a year old.
	out := runLogins(t, map[string]string{"auth.log": in("old", 3) + in("older", 100) + in("now", 1)}, "")
	if !strings.Contains(out, "#YEAR\n") || strings.Contains(out, "\tolder\t") {
		t.Errorf("got\n%s", out)
	}
	if out = runLogins(t, map[string]string{"auth.log": in("a", 100) + in("b", 3) + in("c", 1)}, ""); strings.Contains(out, "#YEAR") {
		t.Errorf("in order:\n%s", out)
	}
}

func TestLoginsScriptManyAddressesOfOneAccount(t *testing.T) {
	var b strings.Builder
	at := time.Now().Add(-time.Hour).Unix()
	for i := range 2100 {
		fmt.Fprintf(&b, "%d h sshd[1]: Accepted password for bob from 127.0.%d.%d port 1 ssh2\n", at, i>>8, i&255)
	}
	fmt.Fprintf(&b, "%d h sshd[1]: Accepted password for root from 203.0.113.5 port 1 ssh2\n", at+1)
	out := runLogins(t, nil, b.String())
	if !strings.Contains(out, "login\troot\t") || !strings.Contains(out, "login\tbob\tother addresses\tpassword\t\t1900\t") {
		t.Errorf("got %d lines\n%.300s", strings.Count(out, "\n"), out)
	}
}
