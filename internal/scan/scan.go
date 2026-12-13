// Package scan runs one Driftkey scan against one host. The CLI and the
// local web UI both call it, so they always behave the same way.
package scan

import (
	"context"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Options configures a scan.
type Options struct {
	// SSHConfigs are extra OpenSSH client config files, searched before the
	// ones in the Driftkey config.
	SSHConfigs []string
	// OnNewHostKey is called when a host key is pinned on first contact.
	OnNewHostKey func(host string, key ssh.PublicKey)
}

// Result is the outcome of a successful scan.
type Result struct {
	Target     string            `json:"target"`
	Hostname   string            `json:"hostname"`
	Kernel     string            `json:"kernel"`
	User       string            `json:"user"`
	Addr       string            `json:"addr"`
	StartedAt  time.Time         `json:"started_at"`
	DurationMS int64             `json:"duration_ms"`
	Processes  []collect.Process `json:"processes"`
	NewHostKey string            `json:"new_host_key,omitempty"`
}

// Run resolves dest (an ssh config alias or user@host[:port]), connects
// and collects facts. The scan is bounded by cfg.Scan.Timeout.
func Run(ctx context.Context, cfg *config.Config, dest string, o Options) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.Scan.Timeout)
	defer cancel()

	files := append(append([]string{}, o.SSHConfigs...), cfg.SSH.ConfigFiles...)
	target, err := transport.ResolveTarget(dest, files)
	if err != nil {
		return nil, err
	}

	res := &Result{Target: dest, User: target.User, Addr: target.Addr(), StartedAt: time.Now()}
	t, err := transport.DialSSH(ctx, target, transport.SSHOptions{
		KnownHosts: cfg.SSH.KnownHosts,
		Sudo:       cfg.Scan.Sudo,
		OnNewHostKey: func(host string, key ssh.PublicKey) {
			res.NewHostKey = ssh.FingerprintSHA256(key)
			if o.OnNewHostKey != nil {
				o.OnNewHostKey(host, key)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	defer t.Close()

	procs, err := collect.Processes(ctx, t)
	if err != nil {
		return nil, err
	}
	info := t.OS()
	res.Hostname, res.Kernel = info.Hostname, info.Kernel
	res.Processes = procs
	res.DurationMS = time.Since(res.StartedAt).Milliseconds()
	return res, nil
}
