package cli

import (
	"context"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"crypto/ed25519"
	"crypto/rand"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func TestHostKeyAsker(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	connect := func(_ context.Context, _ *config.Config, _ string, o scan.Options) (*scan.Result, error) {
		if !o.Approve("web", key) {
			return nil, &transport.UnknownHostKeyError{Host: "web", Fingerprint: ssh.FingerprintSHA256(key)}
		}
		return &scan.Result{}, nil
	}
	for _, c := range []struct {
		name      string
		answer    string
		ask, flag bool
		trusted   bool
	}{
		{"yes", "yes\n", true, false, true},
		{"no", "no\n", true, false, false},
		{"just enter", "\n", true, false, false},
		{"end of input", "", true, false, false},
		{"script", "yes\n", false, false, false},
		{"script with the flag", "", false, true, true},
	} {
		a := hostKeyAsker{in: strings.NewReader(c.answer), out: io.Discard, ask: c.ask, acceptNew: c.flag}
		res, err := a.run(context.Background(), nil, "web", scan.Options{}, connect)
		if got := err == nil && res != nil; got != c.trusted {
			t.Errorf("%s: trusted = %v, want %v (%v)", c.name, got, c.trusted, err)
		}
	}
}
