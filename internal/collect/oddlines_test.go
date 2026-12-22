package collect

import (
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const plainKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJKgMEQTlI4xjh5WJLTYsOHd6AK1K1lI76WSjnFM3RPR"

func keysFile(content string) []byte {
	return []byte("DKMARK DKa\nDKa FILE bob\t/home/bob/.ssh/authorized_keys\n" + content)
}

func cronFile(name, content string) []byte {
	return []byte("DKMARK DKa\nDKa FILE " + name + "\n" + content)
}

func TestAuthorizedKeysKeepsUnreadableLines(t *testing.T) {
	// An exponent over 32 bits: OpenSSH takes it, the Go library does not.
	n := new(big.Int).SetBit(big.NewInt(1), 2047, 1)
	e := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 32), big.NewInt(15))
	blob := ssh.Marshal(struct {
		T    string
		E, N *big.Int
	}{"ssh-rsa", e, n})
	rsa := "ssh-rsa " + base64.StdEncoding.EncodeToString(blob) + " x"

	got, err := parseAuthorizedKeys(keysFile(rsa + "\n# comment\n\n  \t\n" + plainKey + " me\n\u00a0# odd\n"))
	if err != nil || len(got) != 3 {
		t.Fatalf("got %+v, %v", got, err)
	}
	k := got[0]
	if k.Type != KeyUnreadable || !strings.HasPrefix(k.Fingerprint, "line:") || k.User != "bob" || !strings.Contains(k.Comment, "ssh-rsa key (SHA256:") {
		t.Errorf("rsa key = %+v", k)
	}
	if got[1].Type != "ssh-ed25519" || got[2].Type != KeyUnreadable {
		t.Errorf("keys = %+v", got)
	}
	again := ParseAuthorizedKeys(keysFile(plainKey + "\n" + rsa + "\n"))
	if again[1].Fingerprint != k.Fingerprint {
		t.Error("the same line has another key when the file around it changes")
	}
}

func TestAuthorizedKeysLongOptions(t *testing.T) {
	got, err := parseAuthorizedKeys(keysFile(`environment="A=` + strings.Repeat("x", 100_000) + `" ` + plainKey + "\n"))
	if err != nil || len(got) != 1 || got[0].Type != "ssh-ed25519" || len(got[0].Line) > maxLineKept || len(got[0].Options[0]) > maxValueLen {
		t.Errorf("got %d keys, %v", len(got), err)
	}
}

func TestAuthorizedKeysDoesNotCopySecrets(t *testing.T) {
	secret := "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
	k := ParseAuthorizedKeys(keysFile(secret + "\n"))[0]
	if strings.Contains(k.Comment+k.Line, secret[:40]) {
		t.Errorf("a private key pasted into the file was copied: %+v", k)
	}
	u := ParsePasswd([]byte("bob:$6$salt$verysecrethash:x\n"))[0]
	if strings.Contains(u.Name, "salt") || !strings.Contains(u.Name, "bob") {
		t.Errorf("user = %+v", u)
	}
}

func TestUnreadableLinesAreBounded(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		b.WriteString("junk " + strings.Repeat("x", i%97) + "\n")
	}
	keys := ParseAuthorizedKeys(keysFile(b.String()))
	if len(keys) != maxOddLines+1 || !strings.HasPrefix(keys[maxOddLines].Comment, "4950 more lines") {
		t.Errorf("got %d keys", len(keys))
	}
	more := ParseAuthorizedKeys(keysFile(b.String() + "one more\n"))
	if more[maxOddLines].Fingerprint == keys[maxOddLines].Fingerprint {
		t.Error("a line added after the limit is not noticed")
	}
	if c := ParseCron(cronFile("/etc/cron.d/x", b.String())); len(c) != maxOddLines+1 {
		t.Errorf("got %d cron entries", len(c))
	}
	if u := ParsePasswd([]byte(b.String())); len(u) != maxOddLines+1 {
		t.Errorf("got %d users", len(u))
	}
}

func TestCutFilesAreReported(t *testing.T) {
	keys, err := parseAuthorizedKeys(keysFile(plainKey + "\nssh-ed25519 AAAAC3Nz\nDKa CUT\n"))
	if err == nil || !strings.Contains(err.Error(), "/home/bob/.ssh/authorized_keys") || len(keys) != 1 {
		t.Errorf("keys: %+v, %v", keys, err)
	}
	cron, err := parseCron(cronFile("/etc/cron.d/x", "* * * * * root id\n* * * * * root /usr/bi\nDKa CUT\n"))
	if err == nil || !strings.Contains(err.Error(), "/etc/cron.d/x") || len(cron) != 1 {
		t.Errorf("cron: %+v, %v", cron, err)
	}
	// Only the script knows the marker.
	if keys, err := parseAuthorizedKeys(keysFile("DKb CUT\n" + plainKey + "\n")); err != nil || len(keys) != 2 {
		t.Errorf("forged marker: %+v, %v", keys, err)
	}
	// So many lines that the parser stops early.
	if _, err := parseAuthorizedKeys(keysFile(strings.Repeat("\n", 4*maxRecords+5) + plainKey + "\n")); err == nil {
		t.Error("lines past the parser's limit were dropped without an error")
	}
}

func TestParseCronAcceptsCroniesForms(t *testing.T) {
	for line, want := range map[string]CronEntry{
		"-*/5 * * * * root /opt/a":    {User: "root", Schedule: "-*/5 * * * *", Command: "/opt/a"},
		"~ * * * * root /opt/a":       {User: "root", Schedule: "~ * * * *", Command: "/opt/a"},
		"0~59 3 * * * root /opt/a":    {User: "root", Schedule: "0~59 3 * * *", Command: "/opt/a"},
		"-@daily root /opt/a":         {User: "root", Schedule: "-@daily", Command: "/opt/a"},
		"SHELL=/opt/a":                {Schedule: CronEnvironment, Command: "SHELL=/opt/a"},
		` "BASH_ENV" = '/opt/a b' `:   {Schedule: CronEnvironment, Command: "BASH_ENV=/opt/a b"},
		"LD_PRELOAD=/opt/a.so":        {Schedule: CronEnvironment, Command: "LD_PRELOAD=/opt/a.so"},
		`"BASH_FUNC_ls%%"=() { x; }`:  {Schedule: CronEnvironment, Command: "BASH_FUNC_ls%%=() { x; }"},
		"- * * * * root /opt/a":       {Schedule: CronUnreadable, Command: "- * * * * root /opt/a"},
		"\u00a0# * * * * root /opt/a": {Schedule: CronUnreadable, Command: "\u00a0# * * * * root /opt/a"},
	} {
		want.Source = "/etc/cron.d/x"
		got, err := parseCron(cronFile("/etc/cron.d/x", line+"\n"))
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%q: got %+v, %v", line, got, err)
		}
	}
	if got := ParseCron(cronFile("/etc/crontab", "MAILTO=root\nHOME=/\nLANG=C\nRANDOM_DELAY=45\n# x\n\n")); len(got) != 0 {
		t.Errorf("settings that do not change what runs were kept: %+v", got)
	}
}

func TestStockEnvironment(t *testing.T) {
	for cmd, want := range map[string]bool{
		"SHELL=/bin/sh": true, "SHELL=/bin/bash": true, "SHELL=/opt/a": false, "SHELL=": false,
		"PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin": true, "PATH=/sbin:/bin:/usr/sbin:/usr/bin": true,
		"PATH=/tmp:/usr/bin": false, "PATH=/usr/bin:": false, "PATH=": false, "PATH=/usr/bin/../../tmp": false,
		"BASH_ENV=/bin/sh": false, "LD_PRELOAD=/usr/bin": false,
	} {
		if got := (CronEntry{Schedule: CronEnvironment, Command: cmd}).StockEnvironment(); got != want {
			t.Errorf("%s: %v", cmd, got)
		}
	}
	if (CronEntry{Schedule: "* * * * *", Command: "SHELL=/bin/sh"}).StockEnvironment() {
		t.Error("a job was taken for a setting")
	}
}

func TestParsePasswdLikeTheCLibrary(t *testing.T) {
	for line, want := range map[string]User{
		"a:x: 0:0::/root:/bin/sh":        {Name: "a", Home: "/root", Shell: "/bin/sh"},
		"a:x:\t0: 5::/root:/bin/sh":      {Name: "a", GID: 5, Home: "/root", Shell: "/bin/sh"},
		"a:x:+0:0::/root:/bin/sh":        {Name: "a", Home: "/root", Shell: "/bin/sh"},
		"a:x:0:0::/root":                 {Name: "a", Home: "/root"},
		"a:x:0:0":                        {Name: "a"},
		"\u00a0#a:x:0:0::/root:/bin/sh":  {Name: "\u00a0#a", Home: "/root", Shell: "/bin/sh"},
		"+nis:x:1001:1001::/home/n:/b/s": {Name: "+nis", UID: 1001, GID: 1001, Home: "/home/n", Shell: "/b/s"},
	} {
		if got := ParsePasswd([]byte(line + "\n")); len(got) != 1 || got[0] != want {
			t.Errorf("%q: got %+v", line, got)
		}
	}
	for _, line := range []string{"a:x:0", "a:x::0::/:/bin/sh", "a:x:0x0:0::/:/bin/sh", "a:x:-1:0::/:/bin/sh", "a:x:4294967296:0::/:/bin/sh", "::0:0::/:/bin/sh"} {
		if got := ParsePasswd([]byte(line + "\n")); len(got) != 1 || got[0].UID != UIDUnreadable {
			t.Errorf("%q: got %+v, want an unreadable line", line, got)
		}
	}
	if got := ParsePasswd([]byte("# x\n\n+::::::\n-bob::::::\n+@admins::::::\n")); len(got) != 0 {
		t.Errorf("ordinary NIS lines reported: %+v", got)
	}
}

func TestParseProcessesNetworkSockets(t *testing.T) {
	row := "5\t1\t0\tsh\t/bin/sh\t/\tunix:[77]\tunix:[77]\tunix:[78]\tsh\n"
	p, err := ParseProcesses([]byte(row + "#INET 77\n#INETOK\n#END\n"))
	if err != nil || len(p) != 1 || p[0].FD0 != "socket:[77]" || p[0].FD1 != "socket:[77]" || p[0].FD2 != "unix:[78]" {
		t.Errorf("got %+v, %v", p, err)
	}
	if _, err := ParseProcesses([]byte(row + "#END\n")); err == nil {
		t.Error("an unfinished socket lookup is not reported")
	}
}

func TestParseProcessesLongRow(t *testing.T) {
	long := strings.Repeat("d", 4080)
	row := strings.Join([]string{"4242", "1", "1000", "bash", "/" + long, "/" + long, "socket:[1]", long, long, long}, "\t")
	p, err := ParseProcesses([]byte(row + "\n#END\n"))
	if err != nil || len(p) != 1 || p[0].FD0 != "socket:[1]" {
		t.Errorf("got %d processes, %v", len(p), err)
	}
	if _, err := ParseProcesses([]byte("5\t1\n#END\n")); err == nil || !strings.Contains(err.Error(), "1 rows") {
		t.Errorf("a row that could not be read is not reported: %v", err)
	}
}

func TestParseSUIDReportsMissingFiles(t *testing.T) {
	for in, want := range map[string]error{"/a\troot:4755\n#MORE\n#END\n": errSUIDMore, "#SLOW\n/a\troot:4755\n#END\n": errSUIDSlow, "/a\troot:4755\n": errTruncated} {
		files, err := parseSUID([]byte(in))
		if len(files) != 1 || err == nil || err.Error() != want.Error() {
			t.Errorf("%q: %+v, %v", in, files, err)
		}
		if _, complete := ParseSUID([]byte(in)); complete {
			t.Errorf("%q reported complete", in)
		}
	}
}

func TestCleanRemovesHiddenMarks(t *testing.T) {
	if got := clean("a\u202eb\u2066c\u200ed\u009be\x1bf\x7f"); got != "a b c d e f " {
		t.Errorf("got %q", got)
	}
	for _, s := range []string{"/usr/bin/x", "ünï çødé 日本", "a  b", "17 * * * *", "e\u0301"} {
		if clean(s) != s {
			t.Errorf("a normal value changed: %q -> %q", s, clean(s))
		}
	}
}
