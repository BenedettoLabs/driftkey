package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kevinburke/ssh_config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/BenedettoLabs/driftkey/internal/config"
)

// MaxOutput caps how much stdout Driftkey accepts from one command.
const MaxOutput = 16 << 20

// SSHOptions configures an SSH connection.
type SSHOptions struct {
	// KnownHosts is Driftkey's pinned host key file.
	KnownHosts string
	// Sudo is "auto", "always" or "never".
	Sudo string
	// Timeout bounds the TCP connect and handshake.
	Timeout time.Duration
	// OnNewHostKey is called when a host key is pinned for the first time.
	OnNewHostKey func(host string, key ssh.PublicKey)
}

// Target is a resolved SSH destination.
type Target struct {
	Alias         string
	HostName      string
	Port          string
	User          string
	IdentityFiles []string
	// IdentitiesOnly mirrors the ssh config option: offer only IdentityFile keys.
	IdentitiesOnly bool
}

// Addr is host:port.
func (t Target) Addr() string { return net.JoinHostPort(t.HostName, t.Port) }

type sshTransport struct {
	client  *ssh.Client
	useSudo bool
	os      OSInfo
}

// ResolveTarget turns "user@alias:port" or an ssh_config alias into a Target.
func ResolveTarget(dest string, configFiles []string) (Target, error) {
	t := Target{Alias: dest}
	if at := strings.LastIndex(dest, "@"); at >= 0 {
		t.User, t.Alias = dest[:at], dest[at+1:]
	}
	if h, p, err := net.SplitHostPort(t.Alias); err == nil {
		t.Alias, t.Port = h, p
	}

	cfgs, err := loadSSHConfigs(configFiles)
	if err != nil {
		return t, err
	}
	get := func(key string) string {
		for _, c := range cfgs {
			if v, err := c.Get(t.Alias, key); err == nil && v != "" {
				return unquote(v)
			}
		}
		return ""
	}
	t.HostName = get("HostName")
	if t.HostName == "" {
		t.HostName = t.Alias
	}
	if t.Port == "" {
		t.Port = get("Port")
	}
	if t.Port == "" {
		t.Port = "22"
	}
	if t.User == "" {
		t.User = get("User")
	}
	if t.User == "" {
		t.User = os.Getenv("USER")
	}
	t.IdentitiesOnly = strings.EqualFold(get("IdentitiesOnly"), "yes")
	for _, c := range cfgs {
		if vals, err := c.GetAll(t.Alias, "IdentityFile"); err == nil {
			for _, v := range vals {
				if v = unquote(v); v != "" && !strings.Contains(v, "%") {
					t.IdentityFiles = append(t.IdentityFiles, config.ExpandHome(v))
				}
			}
		}
	}
	return t, nil
}

func loadSSHConfigs(patterns []string) ([]*ssh_config.Config, error) {
	_, cfgs, err := loadSSHConfigFiles(patterns)
	return cfgs, err
}

// loadSSHConfigFiles parses every file matching the patterns and returns
// the file names alongside the parsed configs.
func loadSSHConfigFiles(patterns []string) ([]string, []*ssh_config.Config, error) {
	var names []string
	var out []*ssh_config.Config
	for _, pat := range patterns {
		matches, err := filepath.Glob(config.ExpandHome(pat))
		if err != nil {
			return nil, nil, fmt.Errorf("ssh config pattern %q: %w", pat, err)
		}
		for _, m := range matches {
			f, err := os.Open(m)
			if err != nil {
				return nil, nil, err
			}
			c, err := ssh_config.Decode(f)
			f.Close()
			if err != nil {
				return nil, nil, fmt.Errorf("parse %s: %w", m, err)
			}
			names = append(names, m)
			out = append(out, c)
		}
	}
	return names, out, nil
}

// DialSSH connects to a target and probes it.
func DialSSH(ctx context.Context, t Target, opts SSHOptions) (Transport, error) {
	auths, closeAgent := authMethods(t.IdentityFiles, t.IdentitiesOnly)
	defer closeAgent()
	if len(auths) == 0 {
		return nil, errors.New("no SSH credentials found: start ssh-agent or set IdentityFile in your ssh config")
	}
	hostKeyCB, err := pinnedHostKeyCallback(config.ExpandHome(opts.KnownHosts), opts.OnNewHostKey)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	cc := &ssh.ClientConfig{
		User:            t.User,
		Auth:            auths,
		HostKeyCallback: hostKeyCB,
		Timeout:         timeout,
	}

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", t.Addr())
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", t.Addr(), err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, t.Addr(), cc)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh handshake with %s: %w", t.Addr(), err)
	}
	st := &sshTransport{client: ssh.NewClient(c, chans, reqs)}

	switch opts.Sudo {
	case "always":
		st.useSudo = true
	case "auto":
		r, err := st.run(ctx, sudoProbe(), false)
		st.useSudo = err == nil && r.ExitCode == 0
	}

	r, err := st.Run(ctx, Uname())
	if err != nil {
		st.Close()
		return nil, err
	}
	if f := strings.Fields(string(r.Stdout)); len(f) >= 2 {
		st.os = OSInfo{Kernel: f[0], Hostname: f[1]}
	}
	return st, nil
}

func (s *sshTransport) OS() OSInfo   { return s.os }
func (s *sshTransport) Close() error { return s.client.Close() }

func (s *sshTransport) Run(ctx context.Context, cmd Command) (Result, error) {
	return s.run(ctx, cmd, s.useSudo && cmd.needsRoot)
}

func (s *sshTransport) run(ctx context.Context, cmd Command, sudo bool) (Result, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return Result{}, fmt.Errorf("%s: open session: %w", cmd.id, err)
	}
	defer sess.Close()

	line := cmd.String()
	if sudo {
		line = "sudo -n " + line
	}
	// A fixed locale keeps parsers stable across hosts.
	line = "LC_ALL=C " + line

	stdout := &limitedBuffer{max: MaxOutput}
	stderr := &limitedBuffer{max: 64 << 10}
	sess.Stdout = stdout
	sess.Stderr = stderr

	done := make(chan error, 1)
	go func() { done <- sess.Run(line) }()

	var runErr error
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return Result{}, ctx.Err()
	case runErr = <-done:
	}

	res := Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(), Truncated: stdout.truncated}
	var exitErr *ssh.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	default:
		return res, fmt.Errorf("%s: %w", cmd.id, runErr)
	}
	return res, nil
}

// limitedBuffer keeps the first max bytes and discards the rest.
type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
			l.truncated = true
		} else {
			l.buf.Write(p)
		}
	} else if len(p) > 0 {
		l.truncated = true
	}
	return len(p), nil
}

var _ io.Writer = (*limitedBuffer)(nil)

// authMethods offers every candidate key under a single "publickey" method.
// The SSH client tries each method name only once, so splitting agent keys
// and file keys into two methods would let an empty agent use up the
// attempt before the file keys are ever offered. File keys go first because
// they are the ones the ssh config names for this host; with IdentitiesOnly,
// agent keys are not offered at all.
func authMethods(identityFiles []string, identitiesOnly bool) ([]ssh.AuthMethod, func()) {
	files := identityFiles
	if len(files) == 0 {
		for _, n := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			files = append(files, config.ExpandHome("~/.ssh/"+n))
		}
	}
	var fileSigners []ssh.Signer
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		// Passphrase-protected keys are skipped; load them into ssh-agent instead.
		if s, err := ssh.ParsePrivateKey(data); err == nil {
			fileSigners = append(fileSigners, s)
		}
	}

	var agentClient agent.ExtendedAgent
	closeFn := func() {}
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" && !identitiesOnly {
		if conn, err := net.Dial("unix", sock); err == nil {
			agentClient = agent.NewClient(conn)
			closeFn = func() { conn.Close() }
		}
	}
	if len(fileSigners) == 0 && agentClient == nil {
		return nil, closeFn
	}

	cb := func() ([]ssh.Signer, error) {
		signers := append([]ssh.Signer{}, fileSigners...)
		if agentClient != nil {
			// An unreachable or empty agent is not fatal while file keys remain.
			if as, err := agentClient.Signers(); err == nil {
				signers = append(signers, as...)
			}
		}
		return signers, nil
	}
	return []ssh.AuthMethod{ssh.PublicKeysCallback(cb)}, closeFn
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if n := len(s); n >= 2 && s[0] == '"' && s[n-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : n-1]
	}
	return s
}
