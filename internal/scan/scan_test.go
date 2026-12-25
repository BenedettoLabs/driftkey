package scan

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
)

func TestNewResultNeverNullLists(t *testing.T) {
	r := NewResult(collect.Facts{}, []error{errors.New("sockets: boom")}, nil)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"findings", "processes", "sockets", "users", "cron", "units", "keys"} {
		if string(m[k]) != "[]" {
			t.Errorf("%s = %s, want []", k, m[k])
		}
	}
	if string(m["errors"]) != `["sockets: boom"]` {
		t.Errorf("errors = %s", m["errors"])
	}
	for _, k := range []string{"counts", "release", "collected_at", "hostname", "kernel", "addr", "user", "duration_ms"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %q", k)
		}
	}
}

func TestNewResultCounts(t *testing.T) {
	f := collect.Facts{Processes: make([]collect.Process, 3), Keys: make([]collect.AuthKey, 2)}
	r := NewResult(f, nil, []checks.Finding{{CheckID: "P1"}})
	if r.Counts.Processes != 3 || r.Counts.Keys != 2 || r.Counts.Sockets != 0 || len(r.Findings) != 1 {
		t.Errorf("result = %+v", r.Counts)
	}
}

// startSSH runs a minimal SSH server executing commands on this machine.
func startSSH(t *testing.T, client ssh.PublicKey) string {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == string(client.Marshal()) {
			return nil, nil
		}
		return nil, os.ErrPermission
	}}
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

// e2eEnv starts a local SSH server that runs commands on this machine and
// returns a config and ssh config file that reach it as "lab".
func e2eEnv(t *testing.T) (*config.Config, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("collectors target Linux; the test server runs them locally")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	host, port, _ := net.SplitHostPort(startSSH(t, sshPub))
	sshCfg := filepath.Join(dir, "ssh_config")
	conf := "Host lab\n  HostName " + host + "\n  Port " + port + "\n  User tester\n  IdentityFile " + keyPath + "\n"
	if err := os.WriteFile(sshCfg, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.SSH.ConfigFiles = nil
	cfg.SSH.KnownHosts = filepath.Join(dir, "known_hosts")
	cfg.Scan.Sudo = "never"
	return cfg, sshCfg
}

func TestRunEndToEnd(t *testing.T) {
	cfg, sshCfg := e2eEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := Run(ctx, cfg, "lab", Options{SSHConfigs: []string{sshCfg}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Target != "lab" || res.User != "tester" || res.Hostname == "" || res.NewHostKey == "" {
		t.Errorf("identity fields wrong: %+v", res)
	}
	if res.Counts.Processes == 0 || res.Counts.Processes != len(res.Processes) {
		t.Errorf("counts = %+v, processes %d", res.Counts, len(res.Processes))
	}
	if res.Errors == nil || res.Findings == nil {
		t.Error("errors and findings must be non-nil")
	}
	data, _ := json.Marshal(res)
	if !strings.Contains(string(data), `"findings":[`) || !strings.Contains(string(data), `"counts":{`) {
		t.Errorf("json lacks findings/counts: %.300s", data)
	}
}

func TestRunWithStoreDeepThenNormal(t *testing.T) {
	cfg, sshCfg := e2eEnv(t)
	st := openStore(t)
	// Two full scans: a slow CI runner has taken over 90 seconds for both.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	opts := Options{SSHConfigs: []string{sshCfg}, Store: st}

	first, err := Run(ctx, cfg, "lab", opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.Mode != ModeDeep || first.ScanID == 0 || first.ItemsAdded == 0 || first.Baseline.Pending == 0 {
		t.Fatalf("first = mode %s id %d added %d baseline %+v", first.Mode, first.ScanID, first.ItemsAdded, first.Baseline)
	}
	if n, err := AcceptLatest(ctx, st, "lab"); err != nil || n == 0 {
		t.Fatalf("accept = %d, %v", n, err)
	}
	second, err := Run(ctx, cfg, "lab", opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.Mode != ModeNormal || second.ScanID <= first.ScanID {
		t.Errorf("second = mode %s id %d", second.Mode, second.ScanID)
	}
	loaded, _, err := Load(ctx, st, second.ScanID)
	if err != nil || loaded.Target != "lab" || len(loaded.Processes) != len(second.Processes) {
		t.Errorf("load = %v, %v", loaded, err)
	}
}
