package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/ntlm"
)

// winrmServer stands in for WinRM on a Windows host: it checks the sign-in,
// opens and seals messages over HTTP, and gives canned answers in pieces.
type winrmServer struct {
	login  ntlm.Login
	answer func(line string) string
	plain  bool // answers without sealing, as somebody in between would

	mu      sync.Mutex
	conns   map[string]*winrmConn
	actions []string
	raw     []byte // everything received
}

type winrmConn struct {
	seal   *ntlm.Session
	ok     bool
	line   string
	out    string
	waited bool
}

func ntlmChallenge() []byte {
	b := append([]byte("NTLMSSP\x00"), 2, 0, 0, 0)
	b = append(b, make([]byte, 8)...)
	b = binary.LittleEndian.AppendUint32(b, 0xe2898235)
	b = append(b, 1, 2, 3, 4, 5, 6, 7, 8)
	b = append(b, make([]byte, 8)...)
	info := []byte{2, 0, 4, 0, 'P', 0, 'C', 0, 0, 0, 0, 0}
	b = binary.LittleEndian.AppendUint16(b, uint16(len(info)))
	b = binary.LittleEndian.AppendUint16(b, uint16(len(info)))
	b = binary.LittleEndian.AppendUint32(b, 48)
	return append(b, info...)
}

var (
	reAction = regexp.MustCompile(`<a:Action[^>]*>([^<]*)<`)
	reArgs   = regexp.MustCompile(`<r:Arguments>([^<]*)<`)
	reStdin  = regexp.MustCompile(`<r:Stream Name="stdin" CommandId="CMD-1" End="true">([^<]*)<`)
)

func (s *winrmServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raw = append(s.raw, body...)
	c := s.conns[r.RemoteAddr]
	if c == nil {
		c = &winrmConn{}
		s.conns[r.RemoteAddr] = c
	}
	if auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Negotiate "); ok {
		msg, _ := base64.StdEncoding.DecodeString(auth)
		if len(msg) > 8 && msg[8] == 1 {
			w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(ntlmChallenge()))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sess, err := ntlm.ServerSession(s.login, ntlmChallenge(), msg)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		c.ok = true
		if r.TLS == nil {
			c.seal = sess
		}
		return
	}
	if !c.ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if c.seal != nil {
		var err error
		if body, err = openBody(c.seal, body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	status, reply := s.handle(c, string(body))
	out := []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="urn:w" xmlns:r="urn:r"><s:Body>` + reply + `</s:Body></s:Envelope>`)
	if c.seal != nil && !s.plain {
		out = sealBody(c.seal, out)
	}
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

func (s *winrmServer) handle(c *winrmConn, body string) (int, string) {
	action := reAction.FindStringSubmatch(body)[1]
	s.actions = append(s.actions, action[strings.LastIndex(action, "/")+1:])
	switch action {
	case wsCreate:
		return 200, `<r:Shell><r:ShellId>SHELL-1</r:ShellId></r:Shell>`
	case wsCommand:
		c.line = winPowerShellExe
		for _, m := range reArgs.FindAllStringSubmatch(body, -1) {
			if strings.ContainsAny(m[1], " &\"") {
				return 500, "" // Windows would quote it once more
			}
			c.line += " " + m[1]
		}
		c.waited = false
		if !strings.HasSuffix(c.line, " -Command -") {
			c.out = s.answer(c.line)
		}
		return 200, `<r:CommandResponse><r:CommandId>CMD-1</r:CommandId></r:CommandResponse>`
	case wsSend:
		script, _ := base64.StdEncoding.DecodeString(reStdin.FindStringSubmatch(body)[1])
		c.out = s.answer(strings.TrimSuffix(c.line, "-") + string(script))
		return 200, `<r:SendResponse/>`
	case wsReceive:
		if !c.waited {
			c.waited = true
			return 500, `<s:Fault><s:Reason><s:Text>timed out</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="urn:f" Code="` + wsWaited + `"/></s:Detail></s:Fault>`
		}
		n := min(len(c.out), 40)
		part := c.out[:n]
		c.out = c.out[n:]
		state := "Running"
		if c.out == "" {
			state = "Done"
		}
		return 200, `<r:ReceiveResponse><r:Stream Name="stdout" CommandId="CMD-1">` + base64.StdEncoding.EncodeToString([]byte(part)) +
			`</r:Stream><r:CommandState CommandId="CMD-1" State="` + wsShell + `/CommandState/` + state + `"><r:ExitCode>0</r:ExitCode></r:CommandState></r:ReceiveResponse>`
	}
	return 200, ""
}

func windowsAnswers(line string) string {
	switch {
	case strings.Contains(line, "whoami.exe"):
		return "windows\tWEB1\r\nintegrity\tS-1-16-12288\r\nDKEND 2\r\n"
	case strings.Contains(line, "DKSTEP win-host"):
		return "DKSTEP win-host\r\nhost\tWEB1\r\nDKEND 1\r\n"
	}
	return "DKSTEP win-protection\r\nrdp\t0\r\nDKEND 1\r\n"
}

func startWinRM(t *testing.T, s *winrmServer, secure bool) WinRMTarget {
	t.Helper()
	s.conns = map[string]*winrmConn{}
	if s.answer == nil {
		s.answer = windowsAnswers
	}
	s.login = ntlm.Login{User: "admin", Domain: "PC", Password: "s3cret-pass"}
	srv := httptest.NewUnstartedServer(s)
	srv.Config.ErrorLog = nil
	if secure {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return WinRMTarget{Address: host, Port: port, User: `PC\admin`, HTTP: !secure,
		Password: func(context.Context) (string, error) { return "s3cret-pass", nil }}
}

func TestWinRM(t *testing.T) {
	for _, secure := range []bool{false, true} {
		s := &winrmServer{}
		target := startWinRM(t, s, secure)
		pinned := 0
		opts := SSHOptions{KnownHosts: t.TempDir() + "/known", Timeout: 10 * time.Second, OnNewHostKey: func(string, ssh.PublicKey) { pinned++ }}
		tr, err := DialWinRM(context.Background(), target, opts)
		if err != nil {
			t.Fatalf("secure=%v: %v", secure, err)
		}
		if o := tr.OS(); o.Kernel != WindowsKernel || o.Hostname != "WEB1" || !o.Root {
			t.Errorf("%+v", o)
		}
		steps, err := tr.(interface {
			Windows(context.Context) (map[string]WinStep, error)
		}).Windows(context.Background())
		if err != nil || steps["win-host"].Err != nil || steps["win-protection"].Err != nil || steps["win-users"].Err == nil {
			t.Errorf("secure=%v: %v %+v", secure, err, steps)
		}
		if _, err := tr.Run(context.Background(), Passwd()); err == nil {
			t.Error("ran a command for Linux")
		}
		tr.Close()
		if got := s.actions; got[0] != "Create" || got[len(got)-1] != "Delete" {
			t.Errorf("session not opened and closed: %v", got)
		}
		if secure != (pinned == 1) {
			t.Errorf("secure=%v: %d keys pinned", secure, pinned)
		}
		if bytes.Contains(s.raw, []byte("s3cret-pass")) || !secure && bytes.Contains(s.raw, []byte("Envelope")) {
			t.Errorf("secure=%v: something was sent in the clear", secure)
		}
	}
}

func TestWinRMRefuses(t *testing.T) {
	ctx := context.Background()
	opts := SSHOptions{KnownHosts: t.TempDir() + "/known", Timeout: 10 * time.Second}

	target := startWinRM(t, &winrmServer{}, false)
	target.Password = func(context.Context) (string, error) { return "wrong", nil }
	if _, err := DialWinRM(ctx, target, opts); !errors.Is(err, ErrWinRMLogin) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := DialWinRM(ctx, startWinRM(t, &winrmServer{plain: true}, false), opts); !errors.Is(err, errNotSealed) {
		t.Errorf("reply in the clear: %v", err)
	}

	// Before the password is asked for, the key has to be the right one.
	target = startWinRM(t, &winrmServer{}, true)
	target.Password = func(context.Context) (string, error) { t.Error("asked for the password"); return "", nil }
	no := opts
	no.Approve = func(string, ssh.PublicKey) bool { return false }
	var unknown *UnknownHostKeyError
	if _, err := DialWinRM(ctx, target, no); !errors.As(err, &unknown) {
		t.Errorf("key not approved: %v", err)
	}
	_, other := writeClientKey(t, t.TempDir())
	pin, err := pinnedHostKeyCallback(opts.KnownHosts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pin(target.Addr(), &net.TCPAddr{}, other); err != nil {
		t.Fatal(err)
	}
	if _, err := DialWinRM(ctx, target, opts); !errors.Is(err, ErrHostKeyChanged) {
		t.Errorf("changed key: %v", err)
	}
}

func TestWinRMStopsWhenCancelled(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = DialWinRM(ctx, WinRMTarget{Address: host, Port: port, User: "u", HTTP: true, Password: func(context.Context) (string, error) { return "p", nil }},
		SSHOptions{KnownHosts: t.TempDir() + "/known"})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

// When the time is up, the connection's own deadline ends the request at the
// moment that the context gives it up. Closing right then must be safe.
func TestWinRMCloseWhenTimeIsUp(t *testing.T) {
	for range 300 {
		conn, host := net.Pipe() // the host never reads
		c := &winrmClient{t: WinRMTarget{Address: "h", HTTP: true}, conn: conn, br: bufio.NewReader(conn)}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Microsecond)
		if _, _, err := c.post(ctx, "", "", nil); err == nil {
			t.Fatal("a reply from a silent host")
		}
		c.Close()
		cancel()
		host.Close()
	}
}

func FuzzOpenBody(f *testing.F) {
	f.Add([]byte("--Encrypted Boundary\r\nLength=3\r\napplication/octet-stream\r\n\x10\x00\x00\x00aaaaaaaaaaaaaaaaabc"))
	f.Fuzz(func(_ *testing.T, b []byte) {
		l := ntlm.Login{User: "u", Password: "p"}
		_, s, err := ntlm.Authenticate(l, ntlm.Negotiate(), ntlmChallenge())
		if err == nil {
			_, _ = openBody(s, b)
		}
	})
}

func TestReadPasswordFile(t *testing.T) {
	path := t.TempDir() + "/pw"
	for _, tt := range []struct {
		data string
		mode os.FileMode
		want string
	}{
		{"pass word\r\n", 0o600, "pass word"},
		{"x", 0o400, "x"},
		{"x\n", 0o640, ""},
		{"\n", 0o600, ""},
		{"one\ntwo\n", 0o600, ""},
		{strings.Repeat("a", 5000), 0o600, ""},
	} {
		os.Remove(path)
		if err := os.WriteFile(path, []byte(tt.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tt.mode); err != nil {
			t.Fatal(err)
		}
		got, err := ReadPasswordFile(path)
		if got != tt.want || (err == nil) != (tt.want != "") || err != nil && strings.Contains(err.Error(), "two") {
			t.Errorf("%.20q %o: %q, %v", tt.data, tt.mode, got, err)
		}
	}
}
