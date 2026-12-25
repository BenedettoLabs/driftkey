package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestCommandString(t *testing.T) {
	if got := Sockets().String(); !strings.HasPrefix(got, "sh -c '") || !strings.Contains(got, "ss -H -tunap") || !strings.Contains(got, "netstat -tunap") {
		t.Errorf("Sockets = %q", got)
	}
	if got := Passwd().String(); got != "cat /etc/passwd" {
		t.Errorf("Passwd = %q", got)
	}
	c := Command{id: "x", argv: []string{"cat", "it's here", "$(rm -rf /)"}}
	want := `cat 'it'\''s here' '$(rm -rf /)'`
	if got := c.String(); got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
}

func TestResolveTargetFromSSHConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "ssh.config")
	content := "Host lima-lab-web\n  HostName 127.0.0.1\n  Port 60022\n  User nick\n  IdentityFile \"" + dir + "/key\"\n"
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tgt, err := ResolveTarget("lima-lab-web", []string{filepath.Join(dir, "*.config")})
	if err != nil {
		t.Fatal(err)
	}
	if tgt.Addr() != "127.0.0.1:60022" || tgt.User != "nick" {
		t.Errorf("target = %+v", tgt)
	}
	if len(tgt.IdentityFiles) != 1 || tgt.IdentityFiles[0] != dir+"/key" {
		t.Errorf("identity files = %v", tgt.IdentityFiles)
	}

	tgt, err = ResolveTarget("admin@10.0.0.5:2222", nil)
	if err != nil {
		t.Fatal(err)
	}
	if tgt.Addr() != "10.0.0.5:2222" || tgt.User != "admin" {
		t.Errorf("direct target = %+v", tgt)
	}
}

func TestPinnedHostKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "known_hosts")
	var pinned int
	cb, err := pinnedHostKeyCallback(path, nil, func(string, ssh.PublicKey) { pinned++ })
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := newKey(t), newKey(t)
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 60022}

	if err := cb("127.0.0.1:60022", addr, k1); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := cb("127.0.0.1:60022", addr, k1); err != nil {
		t.Fatalf("same key again: %v", err)
	}
	if pinned != 1 {
		t.Errorf("pinned %d times, want 1", pinned)
	}
	if err := cb("127.0.0.1:60022", addr, k2); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("changed key: got %v, want ErrHostKeyChanged", err)
	}
	if err := cb("127.0.0.1:60023", addr, k2); err != nil {
		t.Fatalf("different port is a different host: %v", err)
	}
	for _, bad := range []string{"*", "evil,*", "a b", "a\nb", "!x"} {
		if err := cb(bad, addr, k2); err == nil {
			t.Errorf("pinned a key for %q", bad)
		}
	}
	if err := cb("10.0.0.5.via.bastion:22", addr, k2); err != nil {
		t.Errorf("jump host pin name refused: %v", err)
	}
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestLimitedBuffer(t *testing.T) {
	b := &limitedBuffer{max: 5}
	b.Write([]byte("abc"))
	b.Write([]byte("defg"))
	if b.buf.String() != "abcde" || !b.truncated {
		t.Errorf("buf = %q truncated = %v", b.buf.String(), b.truncated)
	}
}

// Scripts are fixed constants; they must stay free of single quotes (so the
// quoted form is readable) and of anything that looks like a write.
func TestScriptsAreFixedAndReadOnly(t *testing.T) {
	for _, c := range []Command{Processes(), CronTabs(), SystemdUnits(), AuthorizedKeys(), WatchedFiles(), SUIDFiles(), ProcessMemory(), HiddenProcesses(), ChangedPrograms(), ImmutableFiles(), PacketSockets(), ModuleView()} {
		body := c.argv[2]
		if c.argv[0] != "sh" || c.argv[1] != "-c" || !c.needsRoot {
			t.Errorf("%s: argv = %q needsRoot = %v", c.id, c.argv[:2], c.needsRoot)
		}
		if strings.Contains(body, "'") {
			t.Errorf("%s: script contains a single quote", c.id)
		}
		for _, bad := range []string{" rm ", "chmod", "chown", "mv ", " cp ", "curl", "wget", "tee "} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: script contains %q", c.id, bad)
			}
		}
	}
}
