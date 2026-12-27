package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func TestOnlyOnHostedRunners(t *testing.T) {
	env := func(actions, kind string) func(string) string {
		return func(k string) string {
			return map[string]string{"GITHUB_ACTIONS": actions, "RUNNER_ENVIRONMENT": kind}[k]
		}
	}
	if err := onRunner("windows", env("true", "github-hosted")); err != nil {
		t.Error(err)
	}
	for _, c := range [][3]string{{"windows", "", ""}, {"windows", "true", "self-hosted"}, {"windows", "", "github-hosted"}, {"darwin", "true", "github-hosted"}} {
		if onRunner(c[0], env(c[1], c[2])) == nil {
			t.Errorf("%v was accepted", c)
		}
	}
}

func TestScrub(t *testing.T) {
	long := strings.Repeat("aB3", 20)
	for in, want := range map[string]string{
		"run --jitconfig " + long + " x":          "run --jitconfig REDACTED(60) x",
		"a.exe --token abc123":                    "a.exe --token REDACTED(6)",
		"PASSWORD=hunter2; x":                     "PASSWORD=REDACTED(7); x",
		"x " + long:                               "x REDACTED(60)",
		"ghs_abcdefghij0123":                      "REDACTED(18)",
		"x=eyJhbGciOiJIUzI1.eyJzdWIi.sig":         "x=REDACTED(29)",
		"password required for logon":             "password required for logon",
		"ssh-ed25519 AAAA" + long:                 "ssh-ed25519 AAAA" + long,
		strings.Repeat("0A", 32):                  strings.Repeat("0A", 32),
		`C:\Windows\System32\svchost.exe -k a -p`: `C:\Windows\System32\svchost.exe -k a -p`,
	} {
		if got := scrub(in); got != want {
			t.Errorf("%q became %q, not %q", in, got, want)
		}
	}
	rows := "proc\t1\t0\t0\t9\tu\tC:\\u005cagent\\u005ca.exe\ta.exe\ta.exe --anything\r\n" +
		"proc\t2\t0\t0\t9\tu\tC:\\u005cWindows\\u005cx.exe\tx.exe\tx.exe -k\r\nDKEND 2\r\n"
	got := scrubRows("win-processes", rows)
	if strings.Contains(got, "anything") || !strings.Contains(got, "x.exe -k") {
		t.Error(got)
	}
	if o, err := transport.ParseWindows([]byte(got)); err != nil || len(o.Rows) != 2 {
		t.Errorf("scrubbing broke the rows: %v %q", err, got)
	}
	name := "task\t\\u005cMicrosoft-Windows-A-Rather-Long-Name-For-A-Scheduled-Task\tx"
	if got := scrubRows("win-tasks", name); got != name {
		t.Errorf("a name was taken for a secret: %q", got)
	}
}

func TestLinesFit(t *testing.T) {
	for _, n := range []int{0, 1000, 7000} {
		script, want := padded(n)
		if _, err := transport.WindowsLine(transport.WinCmd, script); err != nil || !strings.HasPrefix(want, "LEN ") || n > 0 && (len(script) > n || len(script) < n-40) {
			t.Errorf("%d: %d characters, %v", n, len(script), err)
		}
	}
	if n := len(transport.WindowsArgsTest().EncodedLine(strings.Repeat("long ", 200))); n > 8000 {
		t.Errorf("the longest argument test has %d characters, more than cmd takes", n)
	}
	if text, n := stdinScript(20 << 10); len(text) < 20<<10-60 || len(text) > 20<<10+60 || strings.Count(text, "$n++") != n {
		t.Errorf("%d characters, %d lines", len(text), n)
	}
}

func TestEventsAreSplit(t *testing.T) {
	got := events("<Event xmlns='x'><EventID>1</EventID></Event>\r\n<Event xmlns='x'><EventID Qualifiers='0'>2</EventID></Event>\r\n")
	if len(got) != 2 || eventID.FindStringSubmatch(got[1])[1] != "2" {
		t.Errorf("%q", got)
	}
	m := eventData.FindAllStringSubmatch("<Data Name='IpAddress'>127.0.0.1</Data><Data>x\ny</Data><Data Name='e'/>", -1)
	if len(m) != 2 || m[0][1] != "IpAddress" || m[1][2] != "x\ny" {
		t.Errorf("%q", m)
	}
}

// fakeServer accepts every login and answers every command with handle.
func fakeServer(t *testing.T, handle func(line string, ch ssh.Channel)) func() (*ssh.Client, net.Conn, error) {
	t.Helper()
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-OpenSSH_for_Windows_9.5"}
	conf.AddHostKey(key)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, reqs, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range reqs {
							_ = r.Reply(r.Type == "exec", nil)
							if r.Type == "exec" {
								go handle(string(r.Payload[4:]), ch)
							}
						}
					}()
				}
			}()
		}
	}()
	return func() (*ssh.Client, net.Conn, error) {
		return login(l.Addr().String(), "u", ssh.PublicKeys(key), ssh.FixedHostKey(key.PublicKey()))
	}
}

func exit(ch ssh.Channel, code byte) {
	_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, code})
	ch.Close()
}

// Whatever the server does, every test must run and be written down.
func TestNothingStopsTheTrial(t *testing.T) {
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, handle := range map[string]func(string, ssh.Channel){
		"garbage": func(_ string, ch ssh.Channel) { _, _ = ch.Write([]byte("\xff\x00 what?\nDKEND 7\n")); exit(ch, 0) },
		"refuses": func(_ string, ch ssh.Channel) { exit(ch, 1) },
		"hangs":   func(string, ssh.Channel) {},
		"no exit": func(_ string, ch ssh.Channel) { ch.Close() },
		"good rows": func(_ string, ch ssh.Channel) {
			_, _ = ch.Write([]byte("PIDS 12/powershell.exe 13/cmd.exe 14/sshd.exe\r\na\tb\r\nDKEND 1\r\n"))
			exit(ch, 0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			if err := os.MkdirAll(sshDir(), 0o755); err != nil {
				t.Fatal(err)
			}
			b := &bench{dial: fakeServer(t, handle), out: t.TempDir(), tmp: t.TempDir(), until: time.Now().Add(time.Minute),
				runs: 2, limit: 15 * time.Millisecond, scan: 15 * time.Millisecond, everything: true, hang: 15 * time.Millisecond, watch: 15 * time.Millisecond}
			b.loginAs = func(string, ssh.AuthMethod) (*ssh.Client, net.Conn, error) {
				return nil, nil, errors.New("refused")
			}
			b.tool = func(name string, args ...string) (string, error) {
				switch name {
				case "icacls", "reg":
					return "", nil
				}
				return "junk: \x00", errors.New("no such tool")
			}
			b.all("u", key)
			b.hangUp()
			data, err := os.ReadFile(filepath.Join(b.out, "results.json"))
			var rep report
			if err != nil || json.Unmarshal(data, &rep) != nil {
				t.Fatalf("no usable results: %v", err)
			}
			got := map[string]int{}
			for _, r := range rep.Tests {
				got[r.Name]++
				if strings.Contains(r.Note, "the test itself broke") || strings.Contains(r.Note, "skipped") {
					t.Errorf("%s %s: %s", r.Shell, r.Name, r.Note)
				}
			}
			for _, n := range []string{"scan, full", "scan, constrained", "log growth, full", "arguments", "read stdin to end"} {
				if got[n] != 2 {
					t.Errorf("%q ran %d times", n, got[n])
				}
			}
			if got["scan, few lines, full, 3 scans"] != 2 || got["scan, logged"] != 1 || !strings.Contains(b.summary(), "OpenSSH_for_Windows_9.5") {
				t.Errorf("incomplete: %v", got)
			}
		})
	}
}
