package transport

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestDialThroughJumpHost(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	keyPath, pub := writeClientKey(t, dir)
	hop := func(addr string) Target {
		h, p, _ := net.SplitHostPort(addr)
		return Target{Alias: h, HostName: h, Port: p, User: "tester", IdentityFiles: []string{keyPath}}
	}
	target := hop(startTestServer(t, pub))
	target.Jumps = []Target{hop(startTestServer(t, pub))}
	known := filepath.Join(dir, "known_hosts")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// An unapproved key is reported, not pinned: first the jump host's.
	approved := map[string]bool{}
	opts := SSHOptions{KnownHosts: known, Sudo: "never", Approve: func(_ string, k ssh.PublicKey) bool {
		return approved[ssh.FingerprintSHA256(k)]
	}}
	for hops := 1; hops <= 2; hops++ {
		_, err := DialSSH(ctx, target, opts)
		var unknown *UnknownHostKeyError
		if !errors.As(err, &unknown) {
			t.Fatalf("attempt %d: got %v, want an unknown host key", hops, err)
		}
		if b, _ := os.ReadFile(known); strings.Count(string(b), "\n") != hops-1 {
			t.Fatalf("attempt %d pinned an unapproved key:\n%s", hops, b)
		}
		approved[unknown.Fingerprint] = true
	}
	tr, err := DialSSH(ctx, target, opts)
	if err != nil {
		t.Fatal(err)
	}
	if tr.OS().Kernel == "" {
		t.Error("no answer from the target through the jump host")
	}
	tr.Close()
	if b, _ := os.ReadFile(known); !strings.Contains(string(b), ".via.") {
		t.Errorf("the target's pin does not name the way there:\n%s", b)
	}

	// A jump host that is down is named in the error.
	target.Jumps[0].Port = "1"
	if _, err := DialSSH(ctx, target, opts); err == nil || !strings.HasPrefix(err.Error(), "jump host ") {
		t.Errorf("err = %v", err)
	}
}

func TestResolveJumps(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	content := "Host db\n  HostName 10.0.0.5\n  ProxyJump bastion\n" +
		"Host bastion\n  HostName bastion.example\n  User jump\n" +
		"Host a\n  ProxyJump b\nHost b\n  ProxyJump a\n" +
		"Host cmd\n  ProxyCommand nc %h %p\n"
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []string{cfg}
	tg, err := ResolveTarget("db", files)
	if err != nil || len(tg.Jumps) != 1 || tg.Jumps[0].HostName != "bastion.example" || tg.Jumps[0].User != "jump" {
		t.Fatalf("db = %+v, %v", tg, err)
	}
	for _, bad := range []string{"a", "cmd"} {
		if _, err := ResolveTarget(bad, files); err == nil {
			t.Errorf("%s resolved", bad)
		}
	}

	// Hosts added in Driftkey win over the ssh config, and may jump through it.
	lookup := func(name string) (Spec, bool, error) {
		if name != "app" {
			return Spec{}, false, nil
		}
		return Spec{HostName: "10.0.0.9", Port: "2222", User: "driftkey", IdentityFile: "/k", Jump: "db,u@10.1.1.1:2200"}, true, nil
	}
	tg, err = ResolveWith("app", files, lookup)
	if err != nil {
		t.Fatal(err)
	}
	var way []string
	for _, j := range tg.Jumps {
		way = append(way, j.User+"@"+j.Addr())
	}
	got := strings.Join(way, " ")
	if !strings.HasPrefix(got, "jump@bastion.example:22 ") || !strings.HasSuffix(got, "@10.0.0.5:22 u@10.1.1.1:2200") {
		t.Errorf("way = %s", got)
	}
	if tg.Addr() != "10.0.0.9:2222" || tg.User != "driftkey" || len(tg.IdentityFiles) != 1 {
		t.Errorf("app = %+v", tg)
	}
}
