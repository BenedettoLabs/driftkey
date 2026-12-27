package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// windowsServer is an SSH server that greets like one on Windows and gives
// canned answers. It returns its address and the lines it was sent.
func windowsServer(t *testing.T, clientKey ssh.PublicKey, answer func(line string) string) (string, func() []string) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{ServerVersion: "SSH-2.0-OpenSSH_for_Windows_9.5", PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) != string(clientKey.Marshal()) {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var sent []string
	serve := func(c net.Conn) {
		_, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, creqs, err := nc.Accept()
			if err != nil {
				return
			}
			for req := range creqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				line := string(req.Payload[4 : 4+binary.BigEndian.Uint32(req.Payload)])
				mu.Lock()
				sent = append(sent, line)
				mu.Unlock()
				req.Reply(true, nil)
				ch.Write([]byte(answer(line)))
				ch.SendRequest("exit-status", false, make([]byte, 4))
				break
			}
			ch.Close()
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().String(), func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), sent...) }
}

func dialWindows(t *testing.T, answer func(string) string) (Transport, func() []string, error) {
	t.Helper()
	dir := t.TempDir()
	keyFile, pub := writeClientKey(t, dir)
	addr, sent := windowsServer(t, pub, answer)
	host, port, _ := net.SplitHostPort(addr)
	tr, err := DialSSH(context.Background(), Target{Alias: "win", HostName: host, Port: port, User: "u", IdentityFiles: []string{keyFile}, IdentitiesOnly: true},
		SSHOptions{KnownHosts: dir + "/known_hosts", Sudo: "auto", Timeout: 10 * time.Second})
	if err == nil {
		t.Cleanup(func() { tr.Close() })
	}
	return tr, sent, err
}

func TestWindowsOverSSH(t *testing.T) {
	for shell, says := range map[WinShell]string{WinCmd: "$PSHOME\r\n", WinPowerShell: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\r\n"} {
		tr, sent, err := dialWindows(t, func(line string) string {
			switch {
			case line == winWhichShell:
				return says
			case strings.Contains(line, "whoami.exe"):
				return "windows\tWEB1\r\nintegrity\tS-1-16-12288\r\nDKEND 2\r\n"
			case strings.Contains(line, "DKSTEP win-host"):
				return "DKSTEP win-host\r\nhost\tWEB1\r\nDKEND 1\r\nDKSTEP win-processes\r\nproc\t1\r\nproc\t2" // cut off
			}
			return "DKSTEP win-protection\r\nrdp\t0\r\nDKEND 1\r\n"
		})
		if err != nil {
			t.Fatalf("%s: %v", shell, err)
		}
		if o := tr.OS(); o.Kernel != WindowsKernel || o.Hostname != "WEB1" || !o.Root {
			t.Errorf("%s: %+v", shell, o)
		}
		steps, err := tr.(interface {
			Windows(context.Context) (map[string]WinStep, error)
		}).Windows(context.Background())
		if err != nil || steps["win-host"].Err != nil || steps["win-processes"].Err == nil || steps["win-protection"].Err != nil || steps["win-users"].Err == nil {
			t.Errorf("%s: %v %+v", shell, err, steps)
		}
		n := len(sent())
		if _, err := tr.Run(context.Background(), Passwd()); err == nil {
			t.Errorf("%s: ran a command for Linux", shell)
		}
		for i, line := range sent() {
			if i >= n || strings.Contains(line, "sudo") || strings.Contains(line, "LC_ALL") || i > 0 && !strings.HasPrefix(line, winPowerShellExe) {
				t.Errorf("%s: sent %.80s", shell, line)
			}
		}
	}
}

func TestWindowsProbeRefuses(t *testing.T) {
	for name, answer := range map[string]func(string) string{
		"another shell": func(string) string { return "\n" },
		"no rows": func(line string) string {
			if line == winWhichShell {
				return "$PSHOME\r\n"
			}
			return "\x1b[2Jnot recognized"
		},
	} {
		if _, _, err := dialWindows(t, answer); err == nil || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if isWindowsServer("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13") {
		t.Error("Ubuntu taken for Windows")
	}
}
