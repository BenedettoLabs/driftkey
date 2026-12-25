// Package notify sends word of new findings by email, chat or webhook. It
// sends titles and AI summaries with secrets masked. A webhook also gets the
// masked evidence of each finding if its evidence setting is on; nothing else
// that was collected is sent.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/event"
)

// Finding is one new finding.
type Finding struct {
	Severity string `json:"severity"`
	CheckID  string `json:"check_id"`
	Title    string `json:"title"`
	// The rest goes to webhooks only. Select fills the last two.
	Technique     string            `json:"technique,omitempty"`
	TechniqueName string            `json:"technique_name,omitempty"`
	Evidence      map[string]string `json:"evidence,omitempty"`
	ScanID        int64             `json:"scan_id,omitempty"`
	Key           string            `json:"-"` // the check's own key
	FindingKey    string            `json:"finding_key,omitempty"`
	// FromPackage and InstallGroup tie together what one installation changed.
	FromPackage  string `json:"from_package,omitempty"`
	InstallGroup string `json:"install_group,omitempty"`
}

// Host is what is new on one host.
type Host struct {
	Name     string    `json:"host"`
	Findings []Finding `json:"findings"`
	// Summary is the AI's reading of the scan, if it was asked.
	Summary string `json:"ai_summary,omitempty"`
}

const (
	timeout       = 20 * time.Second
	maxPerHost    = 10
	maxHosts      = 25
	maxTitle      = 300
	maxSummary    = 1200
	signatureName = "X-Driftkey-Signature"
)

var rank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Select keeps the findings at or above the configured severity, masks
// secrets, bounds the size, and puts the worst hosts first.
func Select(a config.Alerts, hosts []Host) []Host {
	min := rank[a.MinSeverity]
	if a.MinSeverity == "" {
		min = rank["medium"]
	}
	var out []Host
	for _, h := range hosts {
		var keep []Finding
		for _, f := range h.Findings {
			if rank[f.Severity] >= min {
				f.FindingKey = event.Key(h.Name, f.CheckID, f.Key, f.Title)
				f.Title = clip(ai.Redact(f.Title), maxTitle)
				f.TechniqueName = event.TechniqueName(f.Technique)
				if a.Webhook != nil && a.Webhook.Evidence {
					f.Evidence = event.Evidence(f.Evidence)
				} else {
					f.Evidence = nil
				}
				keep = append(keep, f)
			}
		}
		if len(keep) == 0 {
			continue
		}
		sort.SliceStable(keep, func(i, j int) bool { return rank[keep[i].Severity] > rank[keep[j].Severity] })
		out = append(out, Host{Name: clip(h.Name, 128), Findings: keep, Summary: clip(ai.Redact(h.Summary), maxSummary)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := rank[out[i].Findings[0].Severity], rank[out[j].Findings[0].Severity]
		return a > b || a == b && out[i].Name < out[j].Name
	})
	return out
}

// clip keeps text on one line, drops control characters and bounds it.
func clip(s string, n int) string { return event.Line(s, n) }

func subject(hosts []Host) string {
	n := 0
	for _, h := range hosts {
		n += len(h.Findings)
	}
	where := hosts[0].Name
	if len(hosts) > 1 {
		where = fmt.Sprintf("%d hosts", len(hosts))
	}
	return fmt.Sprintf("Driftkey: %d new finding(s) on %s (worst: %s)", n, where, hosts[0].Findings[0].Severity)
}

// findingLines gives a line per finding, and one for all that an installation
// changed, where the first of it would be.
func findingLines(fs []Finding) []string {
	groups := baseline.InstallGroups(len(fs), func(i int) (string, string) { return fs[i].InstallGroup, fs[i].FromPackage })
	first, rest := map[int]string{}, map[int]bool{}
	for _, g := range groups {
		first[g.Members[0]] = g.Headline()
		for _, i := range g.Members[1:] {
			rest[i] = true
		}
	}
	var lines []string
	for i, f := range fs {
		if rest[i] {
			continue
		}
		what := f.CheckID + " " + f.Title
		if t, ok := first[i]; ok {
			what = clip(t, maxTitle)
		}
		lines = append(lines, "["+strings.ToUpper(f.Severity)+"] "+what)
	}
	return lines
}

// text writes the plain message used by email and chat.
func text(hosts []Host) string {
	var b strings.Builder
	for i, h := range hosts {
		if i == maxHosts {
			fmt.Fprintf(&b, "\n…and %d more host(s).\n", len(hosts)-maxHosts)
			break
		}
		fmt.Fprintf(&b, "\n%s\n", h.Name)
		lines := findingLines(h.Findings)
		for j, l := range lines {
			if j == maxPerHost {
				fmt.Fprintf(&b, "  …and %d more\n", len(lines)-maxPerHost)
				break
			}
			fmt.Fprintf(&b, "  %s\n", l)
		}
		if h.Summary != "" {
			fmt.Fprintf(&b, "  AI (advice only, may be wrong): %s\n", h.Summary)
		}
	}
	b.WriteString("\nOpen Driftkey to review and decide.\n")
	return b.String()
}

// Send delivers to every configured destination. hosts should come from
// Select; with none there is nothing to send. Errors never include a
// password or webhook address.
func Send(ctx context.Context, a config.Alerts, hosts []Host) error {
	if len(hosts) == 0 {
		return nil
	}
	sub, body := subject(hosts), text(hosts)
	var errs []error
	add := func(name string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	if a.Email != nil {
		add("email", sendEmail(ctx, *a.Email, sub, body))
	}
	if a.Slack != nil {
		// Slack reads <…> as links and mentions.
		escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(sub + "\n" + body)
		add("slack", post(ctx, hookAddr(*a.Slack), map[string]any{"text": escaped}, ""))
	}
	if a.Teams != nil {
		add("teams", post(ctx, hookAddr(*a.Teams), teamsCard(sub, body), ""))
	}
	if w := a.Webhook; w != nil {
		addr := w.URL
		if w.URLEnv != "" {
			addr = os.Getenv(w.URLEnv)
		}
		secret := ""
		if w.SecretEnv != "" {
			if secret = os.Getenv(w.SecretEnv); secret == "" {
				add("webhook", fmt.Errorf("%s is not set", w.SecretEnv))
				return errors.Join(errs...)
			}
		}
		add("webhook", post(ctx, addr, map[string]any{"schema_version": event.SchemaVersion, "subject": sub, "hosts": hosts}, secret))
	}
	return errors.Join(errs...)
}

// hookAddr is a chat webhook's address: given outright, or in a variable.
func hookAddr(h config.HookAlert) string {
	if h.URL != "" {
		return h.URL
	}
	return os.Getenv(h.URLEnv)
}

func teamsCard(sub, body string) map[string]any {
	// A code block stops text from a host being read as Markdown.
	return map[string]any{"type": "message", "attachments": []any{map[string]any{
		"contentType": "application/vnd.microsoft.card.adaptive",
		"content": map[string]any{
			"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
			"body": []any{
				map[string]any{"type": "TextBlock", "text": sub, "weight": "Bolder", "wrap": true},
				map[string]any{"type": "RichTextBlock", "inlines": []any{map[string]any{"type": "TextRun", "text": body, "fontType": "Monospace"}}},
			},
		},
	}}}
}

// post sends JSON over HTTPS, or HTTP to this computer only. Redirects are
// not followed.
func post(ctx context.Context, addr string, payload any, secret string) error {
	if addr == "" {
		return errors.New("the webhook address is not set; check the environment variable")
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return errors.New("the webhook address is not a URL")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return errors.New("the webhook address must use https")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(data))
	if err != nil {
		return errors.New("the webhook address is not usable")
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(data)
		req.Header.Set(signatureName, "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		// The error from net/http quotes the address, which is a secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("could not send: %w", err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("the service answered %s", res.Status)
	}
	return nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func sendEmail(ctx context.Context, c config.EmailAlert, sub, body string) error {
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return errors.New("from is not an email address")
	}
	var to []*mail.Address
	for _, a := range c.To {
		p, err := mail.ParseAddress(a)
		if err != nil {
			return fmt.Errorf("%q is not an email address", a)
		}
		to = append(to, p)
	}
	port := c.Port
	if port == 0 {
		port = 587
		if c.TLS == "tls" {
			port = 465
		}
	}
	password := ""
	if c.PasswordEnv != "" {
		if password = os.Getenv(c.PasswordEnv); password == "" {
			return fmt.Errorf("%s is not set", c.PasswordEnv)
		}
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tlsConfig := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	if c.TLS == "tls" {
		conn = tls.Client(conn, tlsConfig)
	}
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if c.TLS == "" || c.TLS == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("the mail server does not offer STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	if c.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", c.Username, password, c.Host)); err != nil {
			return fmt.Errorf("sign in: %w", err)
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return err
	}
	var list []string
	for _, a := range to {
		if err := client.Rcpt(a.Address); err != nil {
			return err
		}
		list = append(list, a.String())
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	msg := "From: " + from.String() + "\r\n" +
		"To: " + strings.Join(list, ", ") + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("utf-8", clip(sub, 200)) + "\r\n" +
		"Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n" +
		"Auto-Submitted: auto-generated\r\n\r\n" +
		strings.Join(wrap(body, maxLine), "\r\n")
	if _, err := io.WriteString(w, msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// maxLine keeps mail lines well under SMTP's limit of 998 bytes.
const maxLine = 900

// wrap splits text into lines of at most n bytes, at spaces where it can,
// without splitting a UTF-8 character.
func wrap(text string, n int) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		for len(line) > n {
			// Break at a space in the second half, else mid-word, so every
			// pass makes progress past the indent added below.
			cut := strings.LastIndexByte(line[:n], ' ')
			if cut < n/2 {
				cut = n
				for cut > 0 && !utf8.RuneStart(line[cut]) {
					cut--
				}
			}
			out = append(out, line[:cut])
			line = "  " + strings.TrimLeft(line[cut:], " ")
		}
		out = append(out, line)
	}
	return out
}

// TestMessage is a made-up finding for checking that alerts arrive.
func TestMessage() []Host {
	return []Host{{Name: "test-host", Findings: []Finding{{Severity: "high", CheckID: "TEST",
		Title: "This is a test alert from Driftkey. Nothing was found."}}}}
}
