package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// maxOutput caps what is kept of one run.
const maxOutput = 32 << 20

type result struct {
	Stdout, Stderr []byte
	Exit           int
	Took           time.Duration
	TimedOut       bool
	Err            error // the run itself failed, apart from its exit code
}

// problem is why a run that should have worked did not, or "".
func (r result) problem() string {
	switch {
	case r.TimedOut:
		return fmt.Sprintf("no end after %s, %d bytes of output", r.Took.Round(time.Second), len(r.Stdout))
	case r.Err != nil:
		return r.Err.Error()
	case r.Exit != 0:
		return fmt.Sprintf("exit code %d: %s", r.Exit, head(string(r.Stderr)+" "+string(r.Stdout), 200))
	}
	return ""
}

// buffer collects output while a timed out run may still be writing to it.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxOutput - b.b.Len(); room > 0 {
		b.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (b *buffer) copy() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.b.Bytes())
}

// login opens a connection. The socket is returned too, so a test can cut it.
func login(addr, user string, auth ssh.AuthMethod, hostKey ssh.HostKeyCallback) (*ssh.Client, net.Conn, error) {
	conn, err := net.DialTimeout("tcp", addr, 20*time.Second)
	if err != nil {
		return nil, nil, err
	}
	stop := time.AfterFunc(30*time.Second, func() { conn.Close() })
	defer stop.Stop()
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: hostKey})
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return ssh.NewClient(c, chans, reqs), conn, nil
}

// connect returns the shared connection, opening it when needed.
func (b *bench) connect() (*ssh.Client, error) {
	if b.client != nil {
		return b.client, nil
	}
	c, _, err := b.dial()
	if err == nil {
		b.client = c
	}
	return c, err
}

func (b *bench) hangUp() {
	if b.client != nil {
		b.client.Close()
		b.client = nil
	}
}

// run sends one command line, as the product does: without a terminal, and
// with standard input ended at once unless there is some.
func (b *bench) run(line string, limit time.Duration) result {
	return b.runWith(line, "", false, limit)
}

// runWith is run with standard input, which stays open after stdin when open
// is set.
func (b *bench) runWith(line, stdin string, open bool, limit time.Duration) (res result) {
	start := time.Now()
	defer func() { res.Took = time.Since(start) }()
	client, err := b.connect()
	if err != nil {
		return result{Err: fmt.Errorf("connect: %w", err)}
	}
	sess, err := client.NewSession()
	if err != nil {
		b.hangUp()
		return result{Err: fmt.Errorf("open session: %w", err)}
	}
	defer sess.Close()
	var stdout, stderr buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	if open {
		if _, err := sess.StdinPipe(); err != nil {
			return result{Err: err}
		}
	} else {
		sess.Stdin = strings.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(line) }()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	select {
	case <-ctx.Done():
		// The connection may be stuck as well, so the next run gets a new one.
		res = result{Stdout: stdout.copy(), Stderr: stderr.copy(), TimedOut: true}
		b.hangUp()
		return res
	case err = <-done:
	}
	res = result{Stdout: stdout.copy(), Stderr: stderr.copy()}
	var exit *ssh.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.Exit = exit.ExitStatus()
	default:
		res.Err = err
		b.hangUp()
	}
	return res
}

// firstLine reads up to the first line end, for at most limit.
func firstLine(r io.Reader, limit time.Duration) (string, error) {
	got := make(chan string, 1)
	go func() {
		var line []byte
		one := make([]byte, 1)
		for len(line) < 4096 {
			if n, err := r.Read(one); n == 1 && one[0] != '\n' {
				line = append(line, one[0])
			} else if n == 1 || err != nil {
				break
			}
		}
		got <- strings.TrimSpace(string(line))
		_, _ = io.Copy(io.Discard, r)
	}()
	select {
	case l := <-got:
		return l, nil
	case <-time.After(limit):
		return "", fmt.Errorf("no output after %s", limit)
	}
}

// head is the start of s on one line.
func head(s string, n int) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}
