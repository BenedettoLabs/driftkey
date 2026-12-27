// Command trial measures how Windows' SSH server and PowerShell behave with
// the kind of commands Driftkey would send. It logs in to the machine it runs
// on over 127.0.0.1 with a key it makes, tries everything once per default
// shell, and writes results.json and the collectors' raw output. A failed
// test is a result: the rest still runs.
//
// It changes the machine, so it only runs on GitHub's throwaway runners.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type test struct {
	Shell   string  `json:"shell"`
	Name    string  `json:"name"`
	OK      bool    `json:"ok"`
	Note    string  `json:"note"` // the finding in one line
	Seconds float64 `json:"seconds"`
	Data    any     `json:"data,omitempty"`
}

type report struct {
	Image   string  `json:"image"`
	Arch    string  `json:"arch"`
	Started string  `json:"started"`
	Banner  string  `json:"banner"`
	Tests   []*test `json:"tests"`
}

type bench struct {
	dial func() (*ssh.Client, net.Conn, error)
	// loginAs tries another user or key on the same server.
	loginAs func(user string, auth ssh.AuthMethod) (*ssh.Client, net.Conn, error)
	tool    func(name string, args ...string) (string, error)
	client  *ssh.Client
	rep     report
	out     string // where results go
	tmp     string
	until   time.Time
	shell   string
	// everything also repeats the tests that were answered on 2026-12-27.
	everything bool

	// Shortened in tests.
	runs   int
	limit  time.Duration // for one ordinary run
	scan   time.Duration // for a whole scan
	hang   time.Duration // when a run that reads standard input counts as stuck
	watch  time.Duration // how long to look for left-over processes
	settle time.Duration
}

func main() {
	out := flag.String("out", "trial-results", "folder for the results")
	budget := flag.Duration("budget", 50*time.Minute, "start no further test after this long")
	everything := flag.Bool("all", false, "also run the tests of single commands, about 8 minutes")
	flag.Parse()
	if err := onRunner(runtime.GOOS, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := start(*out, *budget, *everything); err != nil {
		fmt.Fprintln(os.Stderr, "trial:", scrub(err.Error()))
		os.Exit(1)
	}
}

func start(out string, budget time.Duration, everything bool) error {
	tmp, err := os.MkdirTemp("", "trial")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	key, err := newKey()
	if err != nil {
		return err
	}
	user := os.Getenv("USERNAME")
	b := &bench{
		tool: tool, out: out, tmp: tmp, everything: everything, until: time.Now().Add(budget),
		runs: 200, limit: time.Minute, scan: 2 * time.Minute, hang: 20 * time.Second, watch: 30 * time.Second, settle: 3 * time.Second,
		rep: report{Image: os.Getenv("ImageOS") + " " + os.Getenv("ImageVersion"), Arch: runtime.GOARCH},
	}
	b.loginAs = func(user string, auth ssh.AuthMethod) (*ssh.Client, net.Conn, error) {
		return login("127.0.0.1:22", user, auth, ownHostKey)
	}
	b.dial = func() (*ssh.Client, net.Conn, error) { return b.loginAs(user, ssh.PublicKeys(key)) }
	defer func() {
		b.hangUp()
		_ = b.setShell("cmd")
		_ = b.setLockdown(false)
		_ = b.setBlockLogging(false)
	}()
	b.all(user, key)
	summary := b.summary()
	fmt.Println(summary)
	if data, err := os.ReadFile(filepath.Join(out, "results.json")); err == nil {
		fmt.Printf("::group::results.json\n%s\n::endgroup::\n", data)
	}
	if f, err := os.OpenFile(os.Getenv("GITHUB_STEP_SUMMARY"), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
		fmt.Fprintln(f, summary)
		f.Close()
	}
	if b.rep.Banner == "" {
		return fmt.Errorf("could not log in, so nothing was measured")
	}
	return nil
}

func newKey() (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// ownHostKey accepts only a key that this machine's sshd has on disk.
func ownHostKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	files, _ := filepath.Glob(filepath.Join(sshDir(), "ssh_host_*_key.pub"))
	for _, f := range files {
		if data, err := os.ReadFile(f); err == nil {
			if k, _, _, _, err := ssh.ParseAuthorizedKey(data); err == nil && bytes.Equal(k.Marshal(), key.Marshal()) {
				return nil
			}
		}
	}
	return fmt.Errorf("the host key is not one of the %d in %s", len(files), sshDir())
}

// test runs one test and saves the results so far. f returns the finding in
// one line, the details, and an error when what was hoped for is not so.
func (b *bench) test(name string, f func() (note string, data any, err error)) bool {
	t := &test{Shell: b.shell, Name: name}
	b.rep.Tests = append(b.rep.Tests, t)
	start := time.Now()
	if start.After(b.until) {
		t.Note = "skipped: out of time"
	} else {
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.OK, t.Note = false, fmt.Sprint("the test itself broke: ", p)
				}
			}()
			note, data, err := f()
			t.OK, t.Note = err == nil, note
			if data != nil {
				t.Data = scrubAll(data)
			}
			if err != nil {
				t.Note = strings.TrimPrefix(note+"; "+err.Error(), "; ")
			}
		}()
	}
	t.Note = head(scrub(t.Note), 500)
	t.Seconds = float64(time.Since(start).Round(10*time.Millisecond)) / float64(time.Second)
	fmt.Printf("%-5v %-10s %-28s %7.1fs  %s\n", t.OK, t.Shell, t.Name, t.Seconds, t.Note)
	if err := b.save(); err != nil {
		fmt.Fprintln(os.Stderr, "save results:", err)
	}
	return t.OK
}

func (b *bench) save() error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(b.rep); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(b.out, "results.json"), buf.Bytes(), 0o644)
}

// keep saves a sample for writing parsers.
func (b *bench) keep(name, text string) error {
	name = filepath.Join(b.out, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	return os.WriteFile(name, []byte(text), 0o644)
}

func (b *bench) summary() string {
	var s strings.Builder
	fmt.Fprintf(&s, "## Windows trial: %s %s\n\nServer: `%s`\n\n| Shell | Test | As hoped | Seconds | Finding |\n|---|---|---|---|---|\n",
		b.rep.Image, b.rep.Arch, b.rep.Banner)
	for _, t := range b.rep.Tests {
		ok := "yes"
		if !t.OK {
			ok = "**no**"
		}
		fmt.Fprintf(&s, "| %s | %s | %s | %.1f | %s |\n", t.Shell, t.Name, ok, t.Seconds, strings.NewReplacer("|", `\|`, "<", "&lt;", "`", "'").Replace(t.Note))
	}
	return s.String()
}
