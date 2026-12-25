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
	// Approve decides whether to trust a host key that is not pinned yet. Nil
	// trusts it (trust on first use).
	Approve func(host string, key ssh.PublicKey) bool
}

// Spec describes a host known to the caller, outside any ssh config.
type Spec struct {
	HostName     string
	Port         string
	User         string
	IdentityFile string
	// Jump is a comma separated list of hosts to go through, as in ProxyJump.
	Jump string
}

// Lookup finds a host by name. ok is false when the name is not known.
type Lookup func(name string) (spec Spec, ok bool, err error)

// Target is a resolved SSH destination.
type Target struct {
	Alias         string
	HostName      string
	Port          string
	User          string
	IdentityFiles []string
	// IdentitiesOnly mirrors the ssh config option: offer only IdentityFile keys.
	IdentitiesOnly bool
	// Jumps are the hosts to connect through, in the order they are dialed.
	Jumps []Target
}

// Addr is host:port.
func (t Target) Addr() string { return net.JoinHostPort(t.HostName, t.Port) }

type sshTransport struct {
	client  *ssh.Client
	hops    []*ssh.Client // jump connections under client, outermost first
	useSudo bool
	os      OSInfo
	// locked holds the scripts a locked host runs as root; nil on others.
	locked map[string]bool
}

// maxJumps bounds a chain of jump hosts.
const maxJumps = 5

// ResolveTarget turns "user@alias:port" or an ssh_config alias into a Target.
func ResolveTarget(dest string, configFiles []string) (Target, error) {
	return ResolveWith(dest, configFiles, nil)
}

// ResolveWith is ResolveTarget with a lookup that is asked about each name
// before the ssh config files are.
func ResolveWith(dest string, configFiles []string, lookup Lookup) (Target, error) {
	cfgs, err := loadSSHConfigs(configFiles)
	if err != nil {
		return Target{Alias: dest}, err
	}
	return resolve(dest, cfgs, lookup, map[string]bool{})
}

// resolve resolves one destination and, through it, its jump hosts. seen
// holds the names on the way here, to stop loops.
func resolve(dest string, cfgs []*ssh_config.Config, lookup Lookup, seen map[string]bool) (Target, error) {
	t := Target{Alias: dest}
	if at := strings.LastIndex(dest, "@"); at >= 0 {
		t.User, t.Alias = dest[:at], dest[at+1:]
	}
	if h, p, err := net.SplitHostPort(t.Alias); err == nil {
		t.Alias, t.Port = h, p
	}
	if seen[t.Alias] {
		return t, fmt.Errorf("jump hosts loop back to %q", t.Alias)
	}
	if len(seen) > maxJumps {
		return t, fmt.Errorf("more than %d jump hosts", maxJumps)
	}
	seen[t.Alias] = true
	defer delete(seen, t.Alias)

	var spec Spec
	known := false
	if lookup != nil {
		var err error
		if spec, known, err = lookup(t.Alias); err != nil {
			return t, err
		}
	}
	get := func(key string) string {
		for _, c := range cfgs {
			if v, err := c.Get(t.Alias, key); err == nil && v != "" {
				return unquote(v)
			}
		}
		return ""
	}
	if known {
		get = func(key string) string {
			return map[string]string{"HostName": spec.HostName, "Port": spec.Port, "User": spec.User, "ProxyJump": spec.Jump}[key]
		}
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
	if known {
		if spec.IdentityFile != "" {
			t.IdentityFiles = []string{config.ExpandHome(spec.IdentityFile)}
		}
	} else {
		for _, c := range cfgs {
			if vals, err := c.GetAll(t.Alias, "IdentityFile"); err == nil {
				for _, v := range vals {
					if v = unquote(v); v != "" && !strings.Contains(v, "%") {
						t.IdentityFiles = append(t.IdentityFiles, config.ExpandHome(v))
					}
				}
			}
		}
	}

	jump := get("ProxyJump")
	if jump == "" || strings.EqualFold(jump, "none") {
		if pc := get("ProxyCommand"); pc != "" && !strings.EqualFold(pc, "none") {
			return t, fmt.Errorf("%s uses ProxyCommand, which is not supported; use ProxyJump", t.Alias)
		}
		return t, nil
	}
	for _, hop := range strings.Split(jump, ",") {
		hop = strings.TrimPrefix(strings.TrimSpace(hop), "ssh://")
		if hop == "" {
			continue
		}
		h, err := resolve(hop, cfgs, lookup, seen)
		if err != nil {
			return t, fmt.Errorf("jump host for %s: %w", t.Alias, err)
		}
		// A jump host's own jumps come before it, unless an earlier hop in
		// this list already leads there.
		if len(t.Jumps) == 0 {
			t.Jumps = append(t.Jumps, h.Jumps...)
		}
		h.Jumps = nil
		t.Jumps = append(t.Jumps, h)
	}
	if len(t.Jumps) > maxJumps {
		return t, fmt.Errorf("more than %d jump hosts", maxJumps)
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

// DialSSH connects to a target, through its jump hosts, and probes it.
func DialSSH(ctx context.Context, t Target, opts SSHOptions) (Transport, error) {
	hostKeyCB, err := pinnedHostKeyCallback(config.ExpandHome(opts.KnownHosts), opts.Approve, opts.OnNewHostKey)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	var clients []*ssh.Client
	closeAll := func() {
		for i := len(clients) - 1; i >= 0; i-- {
			clients[i].Close()
		}
	}
	chain := append(append([]Target{}, t.Jumps...), t)
	for i, hop := range chain {
		var via *ssh.Client
		pin := hop.Addr()
		if i > 0 {
			via = clients[i-1]
			// The same private address can be a different machine behind
			// another jump host, so the pin names the way there.
			pin = net.JoinHostPort(hop.HostName+".via."+chain[i-1].HostName, hop.Port)
		}
		c, err := dialHop(ctx, via, hop, pin, hostKeyCB, timeout)
		if err != nil {
			closeAll()
			if i < len(t.Jumps) {
				return nil, fmt.Errorf("jump host %s: %w", hop.Alias, err)
			}
			return nil, err
		}
		clients = append(clients, c)
	}
	st := &sshTransport{client: clients[len(clients)-1], hops: clients[:len(clients)-1]}

	if opts.Sudo == "always" || opts.Sudo == "auto" {
		// Asked first: on a locked host, trying sudo with anything else is
		// refused and written to the log on every scan.
		if r, err := st.run(ctx, lockedHere(), false); err == nil && r.ExitCode == 0 {
			if r, err := st.run(ctx, lockedList(), false); err == nil && r.ExitCode == 0 {
				st.useSudo, st.locked = true, parseLockedList(string(r.Stdout))
			}
		}
	}
	switch {
	case st.useSudo:
	case opts.Sudo == "always":
		st.useSudo = true
	case opts.Sudo == "auto":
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
	st.os.Root = st.useSudo
	if !st.useSudo {
		if r, err := st.run(ctx, UserID(), false); err == nil && strings.TrimSpace(string(r.Stdout)) == "0" {
			st.os.Root = true
		}
	}
	return st, nil
}

func (s *sshTransport) OS() OSInfo { return s.os }

// Close closes the connection, then the jump connections under it.
func (s *sshTransport) Close() error {
	err := s.client.Close()
	for i := len(s.hops) - 1; i >= 0; i-- {
		s.hops[i].Close()
	}
	return err
}

// dialHop opens one SSH connection, directly or through via.
func dialHop(ctx context.Context, via *ssh.Client, t Target, pin string, hostKeyCB ssh.HostKeyCallback, timeout time.Duration) (*ssh.Client, error) {
	auths, closeAgent := authMethods(t.IdentityFiles, t.IdentitiesOnly)
	defer closeAgent()
	if len(auths) == 0 {
		return nil, fmt.Errorf("no SSH key to log in to %s: start ssh-agent and ssh-add your key, or set IdentityFile for this host "+
			"in your SSH config (a key with a passphrase works only through ssh-agent)", t.Addr())
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if via == nil {
		d := net.Dialer{Timeout: timeout}
		conn, err = d.DialContext(dctx, "tcp", t.Addr())
	} else {
		conn, err = via.DialContext(dctx, "tcp", t.Addr())
	}
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", t.Addr(), err)
	}
	// Tunneled connections have no deadlines, so a stuck handshake is ended
	// by closing the connection.
	stop := context.AfterFunc(dctx, func() { conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, pin, &ssh.ClientConfig{
		User: t.User, Auth: auths, HostKeyCallback: hostKeyCB, Timeout: timeout,
	})
	if !stop() && err == nil {
		err = dctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh handshake with %s: %w", t.Addr(), err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func (s *sshTransport) Run(ctx context.Context, cmd Command) (Result, error) {
	return s.run(ctx, cmd, s.useSudo && cmd.needsRoot)
}

func (s *sshTransport) run(ctx context.Context, cmd Command, sudo bool) (Result, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return Result{}, fmt.Errorf("%s: open session: %w", cmd.id, err)
	}
	defer sess.Close()

	line, stdin := cmd.wire()
	if sudo && s.locked != nil {
		if line, stdin, err = cmd.lockedWire(s.locked); err != nil {
			return Result{}, err
		}
	} else if sudo {
		line = "sudo -n " + line
	}
	// A fixed locale keeps parsers stable across hosts.
	line = "LC_ALL=C " + line

	stdout := &limitedBuffer{max: MaxOutput}
	stderr := &limitedBuffer{max: 64 << 10}
	sess.Stdout = stdout
	sess.Stderr = stderr
	if stdin != "" {
		sess.Stdin = strings.NewReader(stdin)
	}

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
		if sudo && s.locked != nil && res.ExitCode == refusedExit {
			return res, fmt.Errorf("%s: the host's locked setup refused it: %s", cmd.id, printable(stderr.buf.String()))
		}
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
