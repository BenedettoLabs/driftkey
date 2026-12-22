package transport

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
			fmt.Sprintf("guess\troot\t203.0.113.5\tpassword\t12\t2\t%d\t%d\t%d\t", u, u+15, u+60),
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
	for i := range 20000 {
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

func TestLoginsScriptEpisodes(t *testing.T) {
	l := func(x time.Time) string { return fmt.Sprintf("%d.1", x.Unix()) }
	log := ""
	for _, days := range []int{5, 1} {
		at := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
		log += failures(at, l, "root", "203.0.113.5", 10*days) + l(at.Add(time.Minute)) + " h sshd[1]: Accepted password for root from 203.0.113.5 port 1 ssh2\n"
	}
	if out := runLogins(t, nil, log); strings.Count(out, "guess\t") != 2 {
		t.Errorf("a second attack is not reported:\n%s", out)
	}
	// Whether the account that got in was among those tried.
	at := time.Now().Add(-time.Hour)
	log = failures(at, l, "invalid user x", "203.0.113.5", 12) + l(at.Add(time.Minute)) + " h sshd[1]: Accepted password for ann from 203.0.113.5 port 1 ssh2\n"
	if out := runLogins(t, nil, log); !strings.Contains(out, "\t0\nfails\t") {
		t.Errorf("own failures:\n%s", out)
	}
}

func TestLoginsScriptOldYear(t *testing.T) {
	l := func(x time.Time) string { return x.Local().Format("Jan _2 15:04:05") }
	in := func(user string, days int) string {
		return l(time.Now().Add(-time.Duration(days)*24*time.Hour)) + " h sshd[1]: Accepted password for " + user + " from 192.0.2.1 port 1 ssh2\n"
	}
	// Without a year only the order tells that the first is a year old.
	out := runLogins(t, map[string]string{"auth.log": in("old", 3) + in("older", 100) + in("now", 1)}, "")
	if strings.Contains(out, "\told\t") || !strings.Contains(out, "\tnow\t") {
		t.Errorf("got\n%s", out)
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
	if !strings.Contains(out, "login\troot\t") || !strings.Contains(out, "login\tbob\tother addresses\tpassword\t\t2000\t") {
		t.Errorf("got %d lines\n%.300s", strings.Count(out, "\n"), out)
	}
}
