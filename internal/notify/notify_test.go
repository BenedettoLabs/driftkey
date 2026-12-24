package notify

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/event"
)

var sample = []Host{
	{Name: "quiet", Findings: []Finding{{Severity: "low", CheckID: "X1", Title: "new program"}}},
	{Name: "db", Findings: []Finding{
		{Severity: "medium", CheckID: "S4", Title: "new file"},
		{Severity: "critical", CheckID: "P5", Title: "shell <!channel> mysql -pHunter2\r\nBcc: x@y"},
	}},
}

func TestSelect(t *testing.T) {
	got := Select(config.Alerts{}, sample)
	if len(got) != 1 || got[0].Name != "db" || got[0].Findings[0].Severity != "critical" {
		t.Fatalf("got %+v", got)
	}
	if title := got[0].Findings[0].Title; strings.ContainsAny(title, "\r\n") || strings.Contains(title, "Hunter2") {
		t.Errorf("title not cleaned: %q", title)
	}
	if len(Select(config.Alerts{MinSeverity: "low"}, sample)) != 2 {
		t.Error("low severity was dropped")
	}
}

func TestSendWebhooks(t *testing.T) {
	var bodies []string
	var sig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if s := r.Header.Get(signatureName); s != "" {
			sig = s
		}
		if r.URL.Path == "/broken" {
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	t.Setenv("DK_SLACK", srv.URL+"/slack")
	t.Setenv("DK_TEAMS", srv.URL+"/broken")
	t.Setenv("DK_SECRET", "k")
	a := config.Alerts{
		Slack:   &config.HookAlert{URLEnv: "DK_SLACK"},
		Teams:   &config.HookAlert{URLEnv: "DK_TEAMS"},
		Webhook: &config.WebhookAlert{URL: srv.URL + "/hook", SecretEnv: "DK_SECRET"},
	}
	err := Send(context.Background(), a, Select(a, sample))
	if err == nil || !strings.HasPrefix(err.Error(), "teams: ") || strings.Contains(err.Error(), srv.URL) {
		t.Errorf("err = %v", err)
	}
	if len(bodies) != 3 {
		t.Fatalf("%d requests", len(bodies))
	}
	if strings.Contains(bodies[0], "<!channel>") {
		t.Errorf("slack mention not escaped: %s", bodies[0])
	}
	m := hmac.New(sha256.New, []byte("k"))
	m.Write([]byte(bodies[2]))
	if sig != "sha256="+hex.EncodeToString(m.Sum(nil)) {
		t.Errorf("signature %q", sig)
	}

	// Plain http to another machine is refused, without quoting the address.
	t.Setenv("DK_SLACK", "http://hooks.example.com/secret-path")
	err = Send(context.Background(), config.Alerts{Slack: a.Slack}, Select(a, sample))
	if err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("err = %v", err)
	}
}

// A minimal local mail relay.
func TestSendEmail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		reply := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
		reply("220 test")
		var all strings.Builder
		data := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			all.WriteString(line)
			switch {
			case data && line == ".\r\n":
				data = false
				reply("250 ok")
			case data:
			case strings.HasPrefix(line, "DATA"):
				data = true
				reply("354 go")
			case strings.HasPrefix(line, "QUIT"):
				reply("221 bye")
				got <- all.String()
				return
			default:
				reply("250 ok")
			}
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	a := config.Alerts{Email: &config.EmailAlert{Host: "127.0.0.1", Port: n, TLS: "none", From: "dk@example.com", To: []string{"a@example.com"}}}
	if err := Send(context.Background(), a, Select(a, sample)); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	for _, want := range []string{"RCPT TO:<a@example.com>", "Subject: Driftkey: 2 new finding(s) on db (worst: critical)", "[CRITICAL] P5"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "\nBcc:") {
		t.Error("a title added a header")
	}
}

func TestWrap(t *testing.T) {
	long := strings.Repeat("é", 1000) + " " + strings.Repeat("word ", 400)
	lines := wrap("short\n"+long, 900)
	if lines[0] != "short" || len(lines) < 4 {
		t.Fatalf("lines = %d", len(lines))
	}
	var back strings.Builder
	for _, l := range lines {
		if len(l) > 900 || !utf8.ValidString(l) {
			t.Errorf("bad line of %d bytes", len(l))
		}
		back.WriteString(strings.TrimSpace(l))
	}
	if strings.Count(back.String(), "é") != 1000 || strings.Count(back.String(), "word") != 400 {
		t.Error("wrap lost text")
	}
}

// Receivers built before the schema version keep their fields, and get the
// new ones masked.
func TestWebhookFields(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	a := config.Alerts{Webhook: &config.WebhookAlert{URL: srv.URL, Evidence: true}}
	hosts := Select(a, []Host{{Name: "db", Summary: "s", Findings: []Finding{{
		Severity: "high", CheckID: "P5", Title: "t", Technique: "T1059.004", ScanID: 4, Key: "P5:x -pHunter2",
		Evidence: map[string]string{"cmdline": "mysql -pHunter2\nx\x1b"},
	}}}})
	if err := Send(context.Background(), a, hosts); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Version int    `json:"schema_version"`
		Subject string `json:"subject"`
		Hosts   []struct {
			Host     string           `json:"host"`
			Summary  string           `json:"ai_summary"`
			Findings []map[string]any `json:"findings"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.Subject == "" || len(got.Hosts) != 1 || got.Hosts[0].Host != "db" || got.Hosts[0].Summary != "s" {
		t.Fatalf("%s", body)
	}
	f := got.Hosts[0].Findings[0]
	for k, want := range map[string]any{
		"severity": "high", "check_id": "P5", "title": "t", "technique": "T1059.004",
		"technique_name": "Unix Shell", "scan_id": 4.0, "finding_key": event.Key("db", "P5", "P5:x -pHunter2", "t"),
	} {
		if f[k] != want {
			t.Errorf("%s = %v, want %v", k, f[k], want)
		}
	}
	if cmd := f["evidence"].(map[string]any)["cmdline"]; cmd != "mysql -p[REDACTED] x" {
		t.Errorf("evidence = %q", cmd)
	}
	if strings.Contains(string(body), "Hunter2") {
		t.Errorf("secret sent: %s", body)
	}
	if msg := text(hosts); strings.Contains(msg, "cmdline") {
		t.Errorf("evidence in the chat or mail message: %s", msg)
	}
}

// Upgrading must not start sending collected data to an existing receiver.
func TestEvidenceIsOffByDefault(t *testing.T) {
	in := func() []Host {
		return []Host{{Name: "db", Findings: []Finding{{Severity: "high", CheckID: "P5", Title: "t", Evidence: map[string]string{"cmdline": "x"}}}}}
	}
	if got := Select(config.Alerts{Webhook: &config.WebhookAlert{URL: "https://example.com"}}, in()); got[0].Findings[0].Evidence != nil {
		t.Errorf("evidence kept: %v", got[0].Findings[0].Evidence)
	}
	if got := Select(config.Alerts{}, in()); got[0].Findings[0].Evidence != nil {
		t.Errorf("evidence kept without a webhook: %v", got[0].Findings[0].Evidence)
	}
}

func TestTextInstall(t *testing.T) {
	var fs []Finding
	for i := range 30 {
		fs = append(fs, Finding{Severity: "medium", CheckID: "S2", Title: "unit " + strings.Repeat("x", i), FromPackage: "docker-ce", InstallGroup: "install-1"})
	}
	fs = append(fs, Finding{Severity: "high", CheckID: "S3", Title: "New SSH key"})
	msg := text(Select(config.Alerts{}, []Host{{Name: "web", Findings: fs}}))
	if !strings.Contains(msg, "  [HIGH] S3 New SSH key\n  [MEDIUM] Installed or updated docker-ce: 30 changes\n") || strings.Contains(msg, "more") {
		t.Errorf("message: %s", msg)
	}
}
