package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// startTestServer runs a minimal SSH server that executes commands locally,
// accepting only the given client key.
func startTestServer(t *testing.T, clientKey ssh.PublicKey) string {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(clientKey.Marshal()) {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() == "direct-tcpip" {
						go forward(nc)
						continue
					}
					ch, creqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range creqs {
							if req.Type != "exec" {
								req.Reply(false, nil)
								continue
							}
							n := binary.BigEndian.Uint32(req.Payload[:4])
							cmd := exec.Command("sh", "-c", string(req.Payload[4:4+n]))
							cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
							req.Reply(true, nil)
							code := 0
							if err := cmd.Run(); err != nil {
								code = 1
								if ee, ok := err.(*exec.ExitError); ok {
									code = ee.ExitCode()
								}
							}
							status := make([]byte, 4)
							binary.BigEndian.PutUint32(status, uint32(code))
							ch.SendRequest("exit-status", false, status)
							return
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// forward connects a jump channel to the address it asks for.
func forward(nc ssh.NewChannel) {
	var req struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &req); err != nil {
		nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	dst, err := net.Dial("tcp", net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port))))
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		dst.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() { io.Copy(dst, ch); dst.Close() }()
	io.Copy(ch, dst)
	ch.Close()
}

// writeClientKey creates a client key file and returns its path and public key.
func writeClientKey(t *testing.T, dir string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	return keyPath, sshPub
}

func TestDialSSHRunsAllowlistedCommands(t *testing.T) {
	// The test server runs commands on this machine, and the allowlisted
	// commands target Linux (/proc).
	if runtime.GOOS != "linux" {
		t.Skip("allowlisted commands target Linux; test server runs them locally")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	keyPath, sshPub := writeClientKey(t, dir)
	addr := startTestServer(t, sshPub)
	host, port, _ := net.SplitHostPort(addr)

	tgt := Target{Alias: host, HostName: host, Port: port, User: "tester", IdentityFiles: []string{keyPath}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tr, err := DialSSH(ctx, tgt, SSHOptions{KnownHosts: filepath.Join(dir, "known_hosts"), Sudo: "never"})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	if tr.OS().Kernel != "Linux" || tr.OS().Hostname == "" {
		t.Errorf("OS = %+v", tr.OS())
	}
	r, err := tr.Run(ctx, Processes())
	if err != nil {
		t.Fatal(err)
	}
	out := string(r.Stdout)
	if r.ExitCode != 0 || !strings.HasSuffix(out, "#END\n") {
		t.Fatalf("processes exit %d, output not terminated:\n%s", r.ExitCode, out)
	}
	// This test process must be listed, with ten tab-separated fields.
	self := strconv.Itoa(os.Getpid())
	found := false
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if line == "" || strings.HasPrefix(line, "#") { // the network socket list and the end
			continue
		}
		if len(f) != 10 {
			t.Fatalf("record has %d fields: %q", len(f), line)
		}
		if f[0] == self {
			found = true
			if f[1] == "" || f[3] == "" || f[4] == "" {
				t.Errorf("own record is missing fields: %q", line)
			}
		}
	}
	if !found {
		t.Errorf("own pid %s not in process list:\n%s", self, out)
	}
	known, _ := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if !strings.Contains(string(known), "ssh-ed25519") {
		t.Errorf("host key was not pinned: %q", known)
	}
}

// An ssh-agent with no keys (the macOS default) must not stop the
// IdentityFile key from being offered.
func TestDialSSHWithEmptyAgentUsesIdentityFile(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "dk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	keyring := agent.NewKeyring()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keyring, c)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)

	dir := t.TempDir()
	keyPath, sshPub := writeClientKey(t, dir)
	host, port, _ := net.SplitHostPort(startTestServer(t, sshPub))
	tgt := Target{Alias: host, HostName: host, Port: port, User: "tester", IdentityFiles: []string{keyPath}}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tr, err := DialSSH(ctx, tgt, SSHOptions{KnownHosts: filepath.Join(dir, "known_hosts"), Sudo: "never"})
	if err != nil {
		t.Fatalf("dial with empty agent: %v", err)
	}
	tr.Close()
}
