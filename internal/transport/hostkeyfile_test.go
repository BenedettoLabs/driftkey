package transport

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The person compares the fingerprint with the host's own, so the file named
// has to be the one with the key that was offered.
func TestUnknownKeyNamesItsFile(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for want, pub := range map[string]any{
		"/etc/ssh/ssh_host_ed25519_key.pub": edPub,
		"/etc/ssh/ssh_host_ecdsa_key.pub":   &ec.PublicKey,
	} {
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		cb, err := pinnedHostKeyCallback(filepath.Join(t.TempDir(), "known_hosts"), func(string, ssh.PublicKey) bool { return false }, nil)
		if err != nil {
			t.Fatal(err)
		}
		var unknown *UnknownHostKeyError
		if err := cb("web:22", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, key); !errors.As(err, &unknown) || unknown.KeyFile != want {
			t.Errorf("%s: got %v, file %q", key.Type(), err, unknown.KeyFile)
		}
	}
	if got := hostKeyFile("something-new"); got != "/etc/ssh/ssh_host_*_key.pub" {
		t.Errorf("an unknown kind of key: %q", got)
	}
}
