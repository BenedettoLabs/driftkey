package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"crypto/md5"  // #nosec G501 -- the channel binding of NTLM is defined with it
	"crypto/sha1" // #nosec G505 -- Windows shows certificates by it

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/ntlm"
)

// WinRM is Windows' own way to run commands from afar, on since Server 2012.
// It is a web service: each step is a request in SOAP. The sign-in is NTLMv2,
// which never sends the password. Over HTTPS (port 5986) the server's key is
// pinned like an SSH host key unless its certificate is valid. Over HTTP (port
// 5985) every message is encrypted and signed with keys from the sign-in, as
// Windows itself does; Driftkey never sends anything in the clear.

// The ways to reach a Windows host other than SSH.
const (
	WinRM     = "winrm"      // over HTTPS
	WinRMHTTP = "winrm-http" // over HTTP, with encrypted messages
)

// WinRMPort is the usual port for a way to connect.
func WinRMPort(connect string) int {
	if connect == WinRMHTTP {
		return 5985
	}
	return 5986
}

const maxPassword = 1024

// ReadPasswordFile reads a password from the first line of a file that nobody
// else on this computer may read, as ssh demands of private keys.
func ReadPasswordFile(path string) (string, error) {
	f, err := os.Open(config.ExpandHome(path)) // #nosec G304 -- the file the person named for this host
	if err != nil {
		return "", fmt.Errorf("password file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return "", fmt.Errorf("password file: %w", err)
	case !info.Mode().IsRegular():
		return "", fmt.Errorf("password file %s is not a file", path)
	case info.Mode().Perm()&0o077 != 0 && runtime.GOOS != "windows":
		return "", fmt.Errorf("others on this computer may read the password file %s; run: chmod 600 %s", path, shellQuote(config.ExpandHome(path)))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPassword+3))
	if err != nil {
		return "", fmt.Errorf("password file: %w", err)
	}
	line, rest, _ := strings.Cut(strings.TrimPrefix(string(data), "\xef\xbb\xbf"), "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "" || len(line) > maxPassword || strings.TrimSpace(rest) != "" || !utf8.ValidString(line) {
		return "", fmt.Errorf("the password file %s must hold the password on one line and nothing else", path)
	}
	return line, nil
}

// Dial connects to a target the way it asks for.
func Dial(ctx context.Context, t Target, opts SSHOptions) (Transport, error) {
	if t.Connect == "" {
		return DialSSH(ctx, t, opts)
	}
	w := WinRMTarget{Address: t.HostName, Port: t.Port, User: t.User, HTTP: t.Connect == WinRMHTTP}
	w.Password = func(context.Context) (string, error) {
		if len(t.IdentityFiles) == 0 {
			return "", errors.New("no password file is set for this host")
		}
		return ReadPasswordFile(t.IdentityFiles[0])
	}
	return DialWinRM(ctx, w, opts)
}

// WinRMTarget is a Windows host to reach over WinRM.
type WinRMTarget struct {
	Address string
	Port    string // "5986" when empty
	// User is "name", "DOMAIN\name" or "name@domain".
	User string
	// Password is asked for when connecting, and not kept.
	Password func(context.Context) (string, error)
	// HTTP uses HTTP with encrypted messages instead of HTTPS.
	HTTP bool
}

// Addr is host:port.
func (t WinRMTarget) Addr() string {
	port := t.Port
	switch {
	case port != "":
	case t.HTTP:
		port = "5985"
	default:
		port = "5986"
	}
	return net.JoinHostPort(t.Address, port)
}

// ErrWinRMLogin means the host refused the account or its password.
var ErrWinRMLogin = errors.New("the host refused the user name or password")

type winrmTransport struct {
	session
	*winHost
	c *winrmClient
}

// DialWinRM connects to a Windows host over WinRM and probes it.
func DialWinRM(ctx context.Context, t WinRMTarget, opts SSHOptions) (Transport, error) {
	if t.User == "" || t.Password == nil {
		return nil, errors.New("WinRM needs a user name and a password")
	}
	pin, err := pinnedHostKeyCallback(config.ExpandHome(opts.KnownHosts), opts.Approve, opts.OnNewHostKey)
	if err != nil {
		return nil, err
	}
	c := &winrmClient{t: t, pin: pin, timeout: opts.Timeout}
	if c.timeout <= 0 {
		c.timeout = 30 * time.Second
	}
	if err := c.connect(ctx); err != nil {
		c.Close()
		return nil, err
	}
	w := &winrmTransport{c: c, winHost: &winHost{shell: WinCmd, sendLine: c.run}}
	if w.os, err = w.winHost.probe(ctx); err != nil {
		w.Close()
		return nil, err
	}
	w.sendWin = w.follow
	w.send = func(context.Context, string, []string, string) (Result, error) { return Result{}, errOnWindows }
	return w, nil
}

func (w *winrmTransport) Close() error { return w.c.Close() }

// winrmClient holds one connection, which is what the sign-in belongs to.
type winrmClient struct {
	t       WinRMTarget
	pin     ssh.HostKeyCallback
	timeout time.Duration
	conn    net.Conn
	br      *bufio.Reader
	seal    *ntlm.Session // nil over HTTPS
	shellID string
}

const (
	maxWinRMReply = 4 << 20
	winrmIdle     = 90 * time.Second // longer than the server holds a request
)

func (c *winrmClient) Close() error {
	if c.conn == nil {
		return nil
	}
	if c.shellID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = c.ask(ctx, wsDelete, c.shellID, "", "")
		cancel()
		c.shellID = ""
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

func (c *winrmClient) connect(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: c.timeout}).DialContext(dctx, "tcp", c.t.Addr())
	if err != nil {
		return fmt.Errorf("connect to %s: %w", c.t.Addr(), err)
	}
	c.conn = conn
	var binding []byte
	if !c.t.HTTP {
		tc := tls.Client(conn, &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: c.t.Address,
			InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection below checks the certificate or its pinned key
			VerifyConnection:   func(cs tls.ConnectionState) error { return c.verify(cs, conn.RemoteAddr()) },
		})
		c.conn = tc
		if err := tc.HandshakeContext(dctx); err != nil {
			return fmt.Errorf("secure connection to %s: %w", c.t.Addr(), err)
		}
		binding = channelBinding(tc.ConnectionState().PeerCertificates[0])
	}
	c.br = bufio.NewReader(c.conn)
	return c.login(dctx, binding)
}

// verify takes a certificate that this computer trusts for the host's name, or
// one whose key is pinned. Most Windows hosts have one they made themselves.
func (c *winrmClient) verify(cs tls.ConnectionState, remote net.Addr) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the host sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	between := x509.NewCertPool()
	for _, x := range cs.PeerCertificates[1:] {
		between.AddCert(x)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.t.Address, Intermediates: between}); err == nil {
		return nil
	}
	key, err := ssh.NewPublicKey(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("the host's certificate has a kind of key Driftkey cannot pin: %w", err)
	}
	err = c.pin(c.t.Addr(), remote, key)
	var unknown *UnknownHostKeyError
	if errors.As(err, &unknown) {
		sum := sha1.Sum(leaf.Raw) // #nosec G401 -- the form in which Windows shows certificates
		unknown.Thumbprint, unknown.KeyFile = strings.ToUpper(hex.EncodeToString(sum[:])), ""
	}
	return err
}

// channelBinding ties the sign-in to the certificate, so that it is worthless
// on another connection (RFC 5929, tls-server-end-point).
func channelBinding(cert *x509.Certificate) []byte {
	var sum []byte
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h := sha512.Sum384(cert.Raw)
		sum = h[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h := sha512.Sum512(cert.Raw)
		sum = h[:]
	default:
		h := sha256.Sum256(cert.Raw)
		sum = h[:]
	}
	data := append([]byte("tls-server-end-point:"), sum...)
	b := make([]byte, 16, 20+len(data))                        // no addresses
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data))) // #nosec G115
	out := md5.Sum(append(b, data...))                         // #nosec G401
	return out[:]
}

func (c *winrmClient) login(ctx context.Context, binding []byte) error {
	password, err := c.t.Password(ctx)
	if err != nil {
		return err
	}
	l := ntlm.Login{User: c.t.User, Password: password, Target: "HTTP/" + c.t.Address, Binding: binding}
	if domain, user, ok := strings.Cut(c.t.User, `\`); ok {
		l.User, l.Domain = user, strings.TrimPrefix(domain, ".")
	}
	first := ntlm.Negotiate()
	resp, _, err := c.post(ctx, "Negotiate "+base64.StdEncoding.EncodeToString(first), "", nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("%s does not answer like WinRM (status %d)", c.t.Addr(), resp.StatusCode)
	}
	var challenge []byte
	for _, h := range resp.Header.Values("Www-Authenticate") {
		if v, ok := strings.CutPrefix(h, "Negotiate "); ok {
			challenge, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		}
	}
	if challenge == nil {
		return fmt.Errorf("%s does not offer the sign-in (Negotiate) that Driftkey uses", c.t.Addr())
	}
	answer, s, err := ntlm.Authenticate(l, first, challenge)
	if err != nil {
		return err
	}
	if resp, _, err = c.post(ctx, "Negotiate "+base64.StdEncoding.EncodeToString(answer), "", nil); err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ErrWinRMLogin
	}
	if c.t.HTTP {
		c.seal = s
	}
	return nil
}

// post sends one request on the connection and reads the reply.
func (c *winrmClient) post(ctx context.Context, auth, kind string, body []byte) (*http.Response, []byte, error) {
	scheme := "https"
	if c.t.HTTP {
		scheme = "http"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+c.t.Addr()+"/wsman", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "Driftkey")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if kind == "" {
		kind = soapType
	}
	req.Header.Set("Content-Type", kind)

	// The connection is of no use after a request that was given up.
	until := time.Now().Add(winrmIdle)
	if d, ok := ctx.Deadline(); ok && d.Before(until) {
		until = d
	}
	conn := c.conn
	if err := conn.SetDeadline(until); err != nil {
		return nil, nil, err
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		_ = conn.SetDeadline(time.Unix(1, 0))
	})
	defer func() {
		// Or it could still cut short the next request, or meet a connection
		// that was closed since.
		if !stop() {
			<-stopped
		}
	}()
	fail := func(err error) (*http.Response, []byte, error) {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, nil, err
	}
	if err := req.Write(conn); err != nil {
		return fail(err)
	}
	resp, err := http.ReadResponse(c.br, req)
	if err != nil {
		return fail(fmt.Errorf("read the reply of %s: %w", c.t.Addr(), err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWinRMReply+1))
	if err != nil {
		return fail(err)
	}
	if len(data) > maxWinRMReply {
		return nil, nil, errors.New("the host sent a reply that is too large")
	}
	return resp, data, nil
}

const (
	soapType   = "application/soap+xml;charset=UTF-8"
	sealedType = `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"`
	sealedMark = "--Encrypted Boundary"
)

func sealBody(s *ntlm.Session, plain []byte) []byte {
	sig, sealed := s.Seal(plain)
	var b bytes.Buffer
	b.WriteString(sealedMark + "\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=" + soapType + ";Length=" + strconv.Itoa(len(plain)) + "\r\n")
	b.WriteString(sealedMark + "\r\n\tContent-Type: application/octet-stream\r\n")
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(sig))) // #nosec G115
	b.Write(sig)
	b.Write(sealed)
	b.WriteString(sealedMark + "--\r\n")
	return b.Bytes()
}

var errNotSealed = errors.New("the host's reply is not encrypted as it should be")

func openBody(s *ntlm.Session, data []byte) ([]byte, error) {
	head, rest, ok := bytes.Cut(data, []byte("application/octet-stream\r\n"))
	if !ok {
		return nil, errNotSealed
	}
	_, after, ok := bytes.Cut(head, []byte("Length="))
	if !ok {
		return nil, errNotSealed
	}
	digits, _, _ := bytes.Cut(after, []byte("\r\n"))
	n, err := strconv.Atoi(strings.TrimSpace(string(digits)))
	if err != nil || n < 0 || len(rest) < 4+ntlm.SignatureSize || n > len(rest)-4-ntlm.SignatureSize ||
		binary.LittleEndian.Uint32(rest) != ntlm.SignatureSize {
		return nil, errNotSealed
	}
	rest = rest[4:]
	return s.Open(rest[:ntlm.SignatureSize], rest[ntlm.SignatureSize:ntlm.SignatureSize+n])
}

// The steps of running a command.
const (
	wsShell   = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	wsCreate  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	wsDelete  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	wsCommand = wsShell + "/Command"
	wsReceive = wsShell + "/Receive"
	wsSend    = wsShell + "/Send"
	wsSignal  = wsShell + "/Signal"

	// wsWaited is the fault for "nothing new within the time you gave".
	wsWaited = "2150858793"
)

func wsOption(name, value string) string {
	return `<w:Option Name="` + name + `">` + value + `</w:Option>`
}

// envelope is one request. Everything put into it is either fixed or escaped.
func (c *winrmClient) envelope(action, shell, options, body string) []byte {
	var id [16]byte
	_, _ = rand.Read(id[:])
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	h := hex.EncodeToString(id[:])
	uuid := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	scheme := "https"
	if c.t.HTTP {
		scheme = "http"
	}
	s := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
		`xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:r="` + wsShell + `"><s:Header>` +
		`<a:To>` + xmlText(scheme+"://"+c.t.Addr()+"/wsman") + `</a:To>` +
		`<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>` +
		`<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:` + uuid + `</a:MessageID>` +
		`<w:Locale xml:lang="en-US" s:mustUnderstand="false"/><p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/>` +
		`<w:OperationTimeout>PT20S</w:OperationTimeout><w:ResourceURI s:mustUnderstand="true">` + wsShell + `/cmd</w:ResourceURI>` +
		`<a:Action s:mustUnderstand="true">` + action + `</a:Action>`
	if shell != "" {
		s += `<w:SelectorSet><w:Selector Name="ShellId">` + xmlText(shell) + `</w:Selector></w:SelectorSet>`
	}
	if options != "" {
		s += `<w:OptionSet>` + options + `</w:OptionSet>`
	}
	return []byte(s + `</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`)
}

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// wsReply is what Driftkey reads from a reply.
type wsReply struct {
	Selectors []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"Body>ResourceCreated>ReferenceParameters>SelectorSet>Selector"`
	Shell   string `xml:"Body>Shell>ShellId"`
	Command string `xml:"Body>CommandResponse>CommandId"`
	Streams []struct {
		Name string `xml:"Name,attr"`
		Data string `xml:",chardata"`
	} `xml:"Body>ReceiveResponse>Stream"`
	State struct {
		State string `xml:"State,attr"`
		Exit  string `xml:"ExitCode"`
	} `xml:"Body>ReceiveResponse>CommandState"`
	Reason string `xml:"Body>Fault>Reason>Text"`
	Fault  struct {
		Code    string `xml:"Code,attr"`
		Message string `xml:"Message"`
	} `xml:"Body>Fault>Detail>WSManFault"`
}

// errWinRMDenied is error 5: the account may sign in, but not run anything.
var errWinRMDenied = errors.New("the host does not let this account run commands over WinRM; Windows allows that only to administrators")

var errWaited = errors.New("nothing new yet")

func (c *winrmClient) ask(ctx context.Context, action, shell, options, body string) (*wsReply, error) {
	if c.conn == nil {
		return nil, errors.New("the connection is closed")
	}
	msg, kind := c.envelope(action, shell, options, body), soapType
	if c.seal != nil {
		msg, kind = sealBody(c.seal, msg), sealedType
	}
	resp, data, err := c.post(ctx, "", kind, msg)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrWinRMLogin
	}
	if c.seal != nil {
		// Nothing that is not sealed is believed, whatever its status.
		if data, err = openBody(c.seal, data); err != nil {
			return nil, fmt.Errorf("%w (status %d)", err, resp.StatusCode)
		}
	}
	var r wsReply
	if err := xml.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("the host's reply cannot be read (status %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		if r.Fault.Code == wsWaited {
			return nil, errWaited
		}
		if r.Fault.Code == "5" {
			return nil, errWinRMDenied
		}
		why := strings.TrimSpace(r.Reason)
		if why == "" {
			why = strings.TrimSpace(r.Fault.Message)
		}
		if len(why) > 400 {
			why = strings.ToValidUTF8(why[:400], "")
		}
		return nil, fmt.Errorf("WinRM on the host refused (status %d, code %s): %s", resp.StatusCode, printable(r.Fault.Code), printable(why))
	}
	return &r, nil
}

func (c *winrmClient) open(ctx context.Context) error {
	r, err := c.ask(ctx, wsCreate, "", wsOption("WINRS_NOPROFILE", "TRUE")+wsOption("WINRS_CODEPAGE", "437"),
		`<r:Shell><r:InputStreams>stdin</r:InputStreams><r:OutputStreams>stdout stderr</r:OutputStreams></r:Shell>`)
	if err != nil {
		return err
	}
	c.shellID = strings.TrimSpace(r.Shell)
	for _, s := range r.Selectors {
		if s.Name == "ShellId" && c.shellID == "" {
			c.shellID = strings.TrimSpace(s.Value)
		}
	}
	if c.shellID == "" {
		return errors.New("the host did not open a session")
	}
	return nil
}

// run runs one command line that this package made. It is PowerShell with its
// arguments, started without cmd.
func (c *winrmClient) run(ctx context.Context, line string) (Result, error) {
	args, ok := strings.CutPrefix(line, winPowerShellExe+" ")
	if !ok {
		return Result{}, errors.New("not a command of Driftkey")
	}
	if c.shellID == "" {
		if err := c.open(ctx); err != nil {
			return Result{}, err
		}
	}
	// WinRM adds quotes of its own around what it takes for one argument, which
	// breaks a quoted script. So the script goes in as input instead, and every
	// argument is sent apart.
	args, script, piped := strings.Cut(args, ` -Command "`)
	console := "TRUE"
	if piped {
		args, script, console = args+" -Command -", strings.TrimSuffix(script, `"`)+"\r\n", "FALSE"
	}
	var list strings.Builder
	for _, a := range strings.Fields(args) {
		list.WriteString("<r:Arguments>" + xmlText(a) + "</r:Arguments>")
	}
	r, err := c.ask(ctx, wsCommand, c.shellID, wsOption("WINRS_CONSOLEMODE_STDIN", console)+wsOption("WINRS_SKIP_CMD_SHELL", "TRUE"),
		`<r:CommandLine><r:Command>`+xmlText(winPowerShellExe)+`</r:Command>`+list.String()+`</r:CommandLine>`)
	if err != nil {
		return Result{}, err
	}
	id := strings.TrimSpace(r.Command)
	if id == "" {
		return Result{}, errors.New("the host did not start the command")
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = c.ask(sctx, wsSignal, c.shellID, "", `<r:Signal CommandId="`+xmlText(id)+`"><r:Code>`+wsShell+`/signal/terminate</r:Code></r:Signal>`)
	}()
	if piped {
		if _, err := c.ask(ctx, wsSend, c.shellID, "", `<r:Send><r:Stream Name="stdin" CommandId="`+xmlText(id)+`" End="true">`+
			base64.StdEncoding.EncodeToString([]byte(script))+`</r:Stream></r:Send>`); err != nil {
			return Result{}, err
		}
	}
	stdout, stderr := &limitedBuffer{max: MaxOutput}, &limitedBuffer{max: maxStderr}
	for {
		r, err := c.ask(ctx, wsReceive, c.shellID, wsOption("WSMAN_CMDSHELL_OPTION_KEEPALIVE", "TRUE"),
			`<r:Receive><r:DesiredStream CommandId="`+xmlText(id)+`">stdout stderr</r:DesiredStream></r:Receive>`)
		if errors.Is(err, errWaited) {
			continue
		}
		res := Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(), Truncated: stdout.truncated}
		if err != nil {
			return res, err
		}
		for _, s := range r.Streams {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Data))
			if err != nil {
				return res, errors.New("the host's output cannot be read")
			}
			if s.Name == "stdout" {
				_, _ = stdout.Write(b)
			} else {
				_, _ = stderr.Write(b)
			}
		}
		res = Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(), Truncated: stdout.truncated}
		if strings.HasSuffix(r.State.State, "/Done") {
			code, _ := strconv.ParseInt(strings.TrimSpace(r.State.Exit), 10, 64)
			res.ExitCode = int(code)
			return res, nil
		}
		if stdout.truncated {
			return res, nil // the rest would be thrown away
		}
	}
}
