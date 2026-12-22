package cli

// Before the command line trusts a host it has never connected to, the person
// compares its key fingerprint, as ssh itself asks.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// maxNewKeys bounds the questions for one scan: a target and its jump hosts.
const maxNewKeys = 8

// hostKeyAsker decides what happens to a key that is not pinned yet.
type hostKeyAsker struct {
	in  io.Reader
	out io.Writer
	// ask is false when nobody can answer, such as in a script.
	ask       bool
	acceptNew bool
	// mu, when several hosts are scanned at once, keeps to one question at a time.
	mu *sync.Mutex
}

func newHostKeyAsker(acceptNew bool) hostKeyAsker {
	info, err := os.Stdin.Stat()
	return hostKeyAsker{in: os.Stdin, out: os.Stderr, acceptNew: acceptNew,
		ask: err == nil && info.Mode()&os.ModeCharDevice != 0}
}

// run scans, and each time a new key stops the connection, asks about it and
// tries again trusting exactly that key. Asking between attempts keeps a slow
// answer from timing out the handshake.
func (a hostKeyAsker) run(ctx context.Context, cfg *config.Config, dest string, o scan.Options,
	do func(context.Context, *config.Config, string, scan.Options) (*scan.Result, error)) (*scan.Result, error) {
	trusted := map[string]bool{}
	o.Approve = func(_ string, key ssh.PublicKey) bool {
		return a.acceptNew || trusted[ssh.FingerprintSHA256(key)]
	}
	for i := 0; ; i++ {
		res, err := do(ctx, cfg, dest, o)
		var unknown *transport.UnknownHostKeyError
		if !errors.As(err, &unknown) || i == maxNewKeys {
			return res, err
		}
		yes, answered := false, false
		if a.ask {
			yes, answered = a.confirm(unknown)
		}
		if !answered {
			return nil, fmt.Errorf("%w\nRun the scan in a terminal to confirm the fingerprint, or pass --accept-new-host-keys to trust it unseen", unknown)
		}
		if !yes {
			return nil, unknown
		}
		trusted[unknown.Fingerprint] = true
	}
}

// confirm asks the person about one key. answered is false when there was
// nothing to read, as with input from /dev/null.
func (a hostKeyAsker) confirm(unknown *transport.UnknownHostKeyError) (yes, answered bool) {
	if a.mu != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
	}
	fmt.Fprintf(a.out, "%s has not been seen before. Its key fingerprint is\n  %s\nTo compare, run on the host: ssh-keygen -lf %s\nTrust it and connect? (yes/no): ", unknown.Host, unknown.Fingerprint, unknown.KeyFile)
	answer, err := bufio.NewReader(a.in).ReadString('\n')
	return strings.ToLower(strings.TrimSpace(answer)) == "yes", err == nil || answer != ""
}
