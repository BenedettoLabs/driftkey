package ui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestSettingsPageSaves(t *testing.T) {
	s, h, _ := storeServer(t)
	s.opts.Config.AI.Redact = true
	ctx := context.Background()
	call := func(method, path, body string) (int, string) {
		w := do(t, h, method, path, s.Token(), testAddr, body)
		return w.Code, w.Body.String()
	}

	var got atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got.Add(1)
	}))
	defer hook.Close()
	code, body := call("PUT", "/api/settings/alerts", `{"min_severity":"high","email":null,"slack":null,"teams":null,"webhook":{"url":"`+hook.URL+`/secret-path","url_env":"","secret_env":""}}`)
	if code != 200 || strings.Contains(body, "secret-path") {
		t.Fatalf("save alerts = %d, the address must not come back: %s", code, body)
	}
	// Saving again with the address left empty keeps it.
	code, body = call("PUT", "/api/settings/alerts", `{"min_severity":"low","email":null,"slack":null,"teams":null,"webhook":{"url":"","url_env":"","secret_env":""}}`)
	if code != 200 {
		t.Fatalf("keep = %d %s", code, body)
	}
	if code, body = call("POST", "/api/alerting/test", `{}`); code != 200 || got.Load() != 1 {
		t.Fatalf("test alert = %d %s, received %d", code, body, got.Load())
	}

	for _, bad := range []string{
		`{"webhook":{"url":"http://example.com/x"}}`,
		`{"webhook":{"url_env":"AWS_SECRET_ACCESS_KEY"}}`,
		`{"webhook":{"url":"https://example.com/x","secret_env":"HOME"}}`,
		`{"email":{"host":"mail.example.com","from":"a@example.com","to":["b@example.com"],"password_env":"PATH"}}`,
		`{"email":{"host":"mail.example.com","from":"not an address","to":["b@example.com"]}}`,
	} {
		if code, body := call("PUT", "/api/settings/alerts", bad); code != 400 {
			t.Errorf("%s = %d %s", bad, code, body)
		}
	}

	for _, bad := range []string{
		`{"provider":"anthropic","api_key_env":"AWS_SECRET_ACCESS_KEY"}`,
		`{"provider":"anthropic","base_url":"https://example.com"}`,
		`{"provider":"openai","base_url":"https://example.com/v1","api_key_env":"OPENAI_API_KEY"}`,
		`{"provider":"openai","base_url":"http://example.com/v1"}`,
		`{"provider":"mystery"}`,
	} {
		if code, body := call("PUT", "/api/settings/model", bad); code != 400 {
			t.Errorf("%s = %d %s", bad, code, body)
		}
	}
	if code, body := call("PUT", "/api/settings/model", `{"provider":"openai","base_url":"http://localhost:11434/v1","model":"tiny"}`); code != 200 {
		t.Fatalf("model = %d %s", code, body)
	}

	if code, body := call("PUT", "/api/settings/data", `{"redact":false,"save_answers":"on_request","retention":"30d"}`); code != 200 {
		t.Fatalf("data = %d %s", code, body)
	}
	if code, body := call("PUT", "/api/settings/data", `{"memory_checks":false,"suid_search":true,"package_check":false}`); code != 200 {
		t.Fatalf("scan steps: %d %s", code, body)
	} else if !strings.Contains(body, `"memory_checks":false`) || !strings.Contains(body, `"suid_search":true`) {
		t.Fatalf("scan steps not applied: %s", body)
	}
	if code, _ := call("PUT", "/api/settings/data", `{"retention":"soon"}`); code != 400 {
		t.Errorf("bad retention = %d", code)
	}
	c := scan.Effective(ctx, s.opts.Store, s.opts.Config)
	if c.Scan.MemoryChecks || !c.Scan.SUIDSearch || c.Scan.PackageCheck {
		t.Errorf("scan steps = %+v", c.Scan)
	}
	if c.AI.Redact || c.AI.Model != "tiny" || c.MCP.SaveAnswers != "on_request" || c.Store.Retention != "30d" || c.Alerts.MinSeverity != "low" || c.Alerts.Webhook == nil {
		t.Errorf("effective = %+v", c)
	}
	if !s.opts.Config.AI.Redact || s.opts.Config.Alerts.Webhook != nil {
		t.Error("the file's config was changed")
	}

	// Going back to the file drops the saved destinations.
	code, body = call("DELETE", "/api/settings/alerts", "")
	var out struct {
		Destinations []string `json:"destinations"`
		Saved        bool     `json:"alerts_saved"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || code != 200 || out.Saved || len(out.Destinations) != 0 {
		t.Errorf("reset = %d %s", code, body)
	}
}

func TestEmailPasswordStaysWithItsServer(t *testing.T) {
	s, h, _ := storeServer(t)
	s.opts.Config.Alerts.Email = &config.EmailAlert{Host: "mail.example.com", From: "a@example.com", To: []string{"b@example.com"}, PasswordEnv: "SMTP_PASSWORD"}
	put := func(host string) int {
		return do(t, h, "PUT", "/api/settings/alerts", s.Token(), testAddr,
			`{"email":{"host":"`+host+`","from":"a@example.com","to":["b@example.com"],"password_env":"SMTP_PASSWORD"}}`).Code
	}
	if code := put("elsewhere.example.net"); code != 400 {
		t.Errorf("the password variable for another server = %d", code)
	}
	if code := put("mail.example.com"); code != 200 {
		t.Errorf("the same server = %d", code)
	}
}
