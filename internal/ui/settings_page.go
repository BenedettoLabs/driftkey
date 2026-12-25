package ui

// The Settings page: notifications, privacy and history.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// conf is the config with the person's settings applied.
func (s *Server) conf(ctx context.Context) *config.Config {
	return scan.Effective(ctx, s.opts.Store, s.opts.Config)
}

// hookView describes a destination without giving its address back: a chat
// webhook's address is a secret.
type hookView struct {
	Host      string `json:"host,omitempty"`
	URLEnv    string `json:"url_env,omitempty"`
	SecretEnv string `json:"secret_env,omitempty"`
}

type emailView struct {
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	Username    string   `json:"username"`
	PasswordEnv string   `json:"password_env"`
	From        string   `json:"from"`
	To          []string `json:"to"`
	TLS         string   `json:"tls"`
}

type alertsView struct {
	MinSeverity string     `json:"min_severity"`
	Email       *emailView `json:"email"`
	Slack       *hookView  `json:"slack"`
	Teams       *hookView  `json:"teams"`
	Webhook     *hookView  `json:"webhook"`
}

func viewAlerts(a config.Alerts) alertsView {
	v := alertsView{MinSeverity: a.MinSeverity}
	if v.MinSeverity == "" {
		v.MinSeverity = "medium"
	}
	if e := a.Email; e != nil {
		v.Email = &emailView{Host: e.Host, Port: e.Port, Username: e.Username, PasswordEnv: e.PasswordEnv, From: e.From, To: e.To, TLS: e.TLS}
	}
	host := func(addr string) string {
		u, err := url.Parse(addr)
		if err != nil {
			return ""
		}
		return u.Host
	}
	if h := a.Slack; h != nil {
		v.Slack = &hookView{Host: host(h.URL), URLEnv: h.URLEnv}
	}
	if h := a.Teams; h != nil {
		v.Teams = &hookView{Host: host(h.URL), URLEnv: h.URLEnv}
	}
	if h := a.Webhook; h != nil {
		v.Webhook = &hookView{Host: host(h.URL), URLEnv: h.URLEnv, SecretEnv: h.SecretEnv}
	}
	return v
}

func (s *Server) settingsBody(ctx context.Context) map[string]any {
	c := s.conf(ctx)
	saved := func(name string) bool {
		v, _ := s.opts.Store.Setting(ctx, name)
		return v != ""
	}
	retention := c.Store.Retention
	if retention == "" {
		retention = "0"
	}
	return map[string]any{
		"alerts": viewAlerts(c.Alerts), "alerts_saved": saved(scan.SettingAlerts),
		"destinations": c.Alerts.Destinations(),
		"model": map[string]any{"provider": c.AI.Provider, "base_url": c.AI.BaseURL, "model": c.AI.Model, "api_key_env": c.AI.APIKeyEnv,
			"key_set": c.AI.APIKeyEnv != "" && os.Getenv(c.AI.APIKeyEnv) != ""},
		"model_saved": saved(scan.SettingModel),
		// What each choice fills in. They live here because the page's
		// files hold no outside addresses.
		"presets": []map[string]string{
			{"id": "ollama", "label": "Ollama on this computer (free, private)", "provider": "openai", "base_url": "http://localhost:11434/v1", "model": "llama3.1:8b"},
			{"id": "claude", "label": "Claude (Anthropic)", "provider": "anthropic", "model": ai.DefaultAnthropicModel},
			{"id": "openai", "label": "OpenAI", "provider": "openai", "base_url": ai.DefaultOpenAIBaseURL, "model": ai.DefaultOpenAIModel, "api_key_env": "OPENAI_API_KEY"},
			{"id": "other", "label": "Another OpenAI-compatible server", "provider": "openai"},
			{"id": "none", "label": "No built-in AI"},
		},
		"redact": c.AI.Redact, "memory_checks": c.Scan.MemoryChecks, "suid_search": c.Scan.SUIDSearch, "package_check": c.Scan.PackageCheck, "save_answers": c.MCP.SaveAnswers, "retention": retention,
	}
}

func (s *Server) handleSettings(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	return http.StatusOK, s.settingsBody(r.Context())
}

// hookInput is a chat or web destination as the page sends it. Empty URL and
// variable keep the address already set.
type hookInput struct {
	URL       string `json:"url"`
	URLEnv    string `json:"url_env"`
	SecretEnv string `json:"secret_env"`
}

var envName = regexp.MustCompile(`^DRIFTKEY_[A-Za-z0-9_]{1,80}$`)

// checkEnv limits which variables the page can name, so it cannot be used to
// send some other secret of this computer somewhere. A name already in use
// is kept.
func checkEnv(name, current string) error {
	if name == "" || name == current || envName.MatchString(name) {
		return nil
	}
	return fmt.Errorf("an environment variable set here must start with DRIFTKEY_, got %q", name)
}

func checkAddress(addr string) error {
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" || len(addr) > 1000 {
		return errors.New("that is not a web address")
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return errors.New("the address must start with https://")
	}
	return nil
}

// hook merges what the page sent with the destination already set.
func hook(in *hookInput, curURL, curEnv, curSecret string) (addr, env, secret string, err error) {
	addr, env, secret = strings.TrimSpace(in.URL), strings.TrimSpace(in.URLEnv), strings.TrimSpace(in.SecretEnv)
	if addr != "" && env != "" {
		return "", "", "", errors.New("give an address or a variable, not both")
	}
	if addr == "" && env == "" {
		addr, env = curURL, curEnv
	}
	if addr == "" && env == "" {
		return "", "", "", errors.New("an address is needed")
	}
	if addr != "" {
		if err := checkAddress(addr); err != nil {
			return "", "", "", err
		}
	}
	if err := checkEnv(env, curEnv); err != nil {
		return "", "", "", err
	}
	return addr, env, secret, checkEnv(secret, curSecret)
}

func (s *Server) handleSetAlerts(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var in struct {
		MinSeverity string     `json:"min_severity"`
		Email       *emailView `json:"email"`
		Slack       *hookInput `json:"slack"`
		Teams       *hookInput `json:"teams"`
		Webhook     *hookInput `json:"webhook"`
	}
	if err := readJSON(r, &in); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	cur := s.conf(r.Context()).Alerts
	a := config.Alerts{MinSeverity: in.MinSeverity}
	bad := func(where string, err error) (int, any) {
		return http.StatusBadRequest, apiError(where + ": " + err.Error())
	}
	if e := in.Email; e != nil {
		currentEnv := ""
		if cur.Email != nil && cur.Email.Host == strings.TrimSpace(e.Host) && cur.Email.Username == e.Username {
			currentEnv = cur.Email.PasswordEnv
		}
		if err := checkEnv(e.PasswordEnv, currentEnv); err != nil {
			return bad("Email", err)
		}
		if e.Port < 0 || e.Port > 65535 || len(e.To) > 20 {
			return bad("Email", errors.New("check the port and the recipients"))
		}
		if _, err := mail.ParseAddress(e.From); err != nil {
			return bad("Email", errors.New("From is not an email address"))
		}
		for _, to := range e.To {
			if _, err := mail.ParseAddress(to); err != nil {
				return bad("Email", fmt.Errorf("%q is not an email address", to))
			}
		}
		a.Email = &config.EmailAlert{Host: strings.TrimSpace(e.Host), Port: e.Port, Username: e.Username, PasswordEnv: e.PasswordEnv, From: e.From, To: e.To, TLS: e.TLS}
	}
	if in.Slack != nil {
		var c config.HookAlert
		if cur.Slack != nil {
			c = *cur.Slack
		}
		addr, env, _, err := hook(in.Slack, c.URL, c.URLEnv, "")
		if err != nil {
			return bad("Slack", err)
		}
		a.Slack = &config.HookAlert{URL: addr, URLEnv: env}
	}
	if in.Teams != nil {
		var c config.HookAlert
		if cur.Teams != nil {
			c = *cur.Teams
		}
		addr, env, _, err := hook(in.Teams, c.URL, c.URLEnv, "")
		if err != nil {
			return bad("Teams", err)
		}
		a.Teams = &config.HookAlert{URL: addr, URLEnv: env}
	}
	if in.Webhook != nil {
		var c config.WebhookAlert
		if cur.Webhook != nil {
			c = *cur.Webhook
		}
		addr, env, secret, err := hook(in.Webhook, c.URL, c.URLEnv, c.SecretEnv)
		if err != nil {
			return bad("Webhook", err)
		}
		a.Webhook = &config.WebhookAlert{URL: addr, URLEnv: env, SecretEnv: secret,
			// Set in the config file, for that address only.
			Evidence: c.Evidence && addr == c.URL && env == c.URLEnv}
	}
	if err := a.Check(); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	data, err := json.Marshal(a)
	if err != nil {
		return storeError(err)
	}
	if err := s.opts.Store.SetSetting(r.Context(), scan.SettingAlerts, string(data)); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	return http.StatusOK, s.settingsBody(r.Context())
}

// handleResetAlerts goes back to what the config file says.
func (s *Server) handleResetAlerts(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	if err := s.opts.Store.SetSetting(r.Context(), scan.SettingAlerts, ""); err != nil {
		return storeError(err)
	}
	return http.StatusOK, s.settingsBody(r.Context())
}

// handleSetData changes privacy, history and scan settings, one or more at once.
func (s *Server) handleSetData(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var in struct {
		Redact      *bool   `json:"redact"`
		SaveAnswers *string `json:"save_answers"`
		Retention   *string `json:"retention"`

		MemoryChecks *bool `json:"memory_checks"`
		SUIDSearch   *bool `json:"suid_search"`
		PackageCheck *bool `json:"package_check"`
	}
	if err := readJSON(r, &in); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	set := map[string]string{}
	for name, on := range map[string]*bool{scan.SettingRedact: in.Redact, scan.SettingMemoryChecks: in.MemoryChecks, scan.SettingSUIDSearch: in.SUIDSearch, scan.SettingPackageCheck: in.PackageCheck} {
		if on == nil {
			continue
		}
		set[name] = "off"
		if *on {
			set[name] = "on"
		}
	}
	if v := in.SaveAnswers; v != nil {
		if *v != "auto" && *v != "on_request" {
			return http.StatusBadRequest, apiError("save_answers must be auto or on_request")
		}
		set[scan.SettingSaveAnswers] = *v
	}
	if v := in.Retention; v != nil {
		if _, err := store.ParseRetention(*v); err != nil || *v == "" {
			return http.StatusBadRequest, apiError("choose how long to keep history, such as 90d, or 0 to keep it all")
		}
		set[scan.SettingRetention] = *v
	}
	for k, v := range set {
		if err := s.opts.Store.SetSetting(r.Context(), k, v); err != nil {
			return storeError(err)
		}
	}
	return http.StatusOK, s.settingsBody(r.Context())
}

// checkModel limits what the page can set. A key is named, never typed, and
// each name can only be sent where it belongs: otherwise the page could be
// used to send a secret of this computer to another server.
func checkModel(m, cur config.AI) error {
	if m.Provider == "" {
		return nil
	}
	if m.Provider != "anthropic" && m.Provider != "openai" {
		return errors.New("choose Ollama, Claude, OpenAI, another compatible server or none")
	}
	if len(m.Model) > 200 || len(m.BaseURL) > 500 {
		return errors.New("the model name or address is too long")
	}
	same := m.Provider == cur.Provider && m.BaseURL == cur.BaseURL
	if same && m.APIKeyEnv == cur.APIKeyEnv {
		return nil
	}
	if m.Provider == "anthropic" {
		if m.BaseURL != "" {
			return errors.New("a different address for Claude can only be set in the config file")
		}
		if m.APIKeyEnv != "" && m.APIKeyEnv != "ANTHROPIC_API_KEY" && !envName.MatchString(m.APIKeyEnv) {
			return errors.New("the key variable must be ANTHROPIC_API_KEY or start with DRIFTKEY_")
		}
		return nil
	}
	host := "api.openai.com"
	if m.BaseURL != "" {
		if err := checkAddress(m.BaseURL); err != nil {
			return fmt.Errorf("API address: %w (a plain http server elsewhere can only be set in the config file)", err)
		}
		u, _ := url.Parse(m.BaseURL)
		if u.Scheme == "https" {
			host = u.Host
		} else {
			host = ""
		}
	}
	if m.APIKeyEnv == "OPENAI_API_KEY" && host == "api.openai.com" {
		return nil
	}
	if m.APIKeyEnv != "" && !envName.MatchString(m.APIKeyEnv) {
		return errors.New("the key variable must start with DRIFTKEY_ (OPENAI_API_KEY works with OpenAI's own address)")
	}
	return nil
}

func (s *Server) handleSetModel(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var in struct {
		Provider  string `json:"provider"`
		BaseURL   string `json:"base_url"`
		Model     string `json:"model"`
		APIKeyEnv string `json:"api_key_env"`
	}
	if err := readJSON(r, &in); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	m := config.AI{Provider: in.Provider, BaseURL: strings.TrimSpace(in.BaseURL), Model: strings.TrimSpace(in.Model), APIKeyEnv: strings.TrimSpace(in.APIKeyEnv)}
	if m.Provider == "" {
		m = config.AI{}
	}
	if err := checkModel(m, s.conf(r.Context()).AI); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	data, err := json.Marshal(m)
	if err != nil {
		return storeError(err)
	}
	if err := s.opts.Store.SetSetting(r.Context(), scan.SettingModel, string(data)); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	return http.StatusOK, s.settingsBody(r.Context())
}

func (s *Server) handleResetModel(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	if err := s.opts.Store.SetSetting(r.Context(), scan.SettingModel, ""); err != nil {
		return storeError(err)
	}
	return http.StatusOK, s.settingsBody(r.Context())
}

// handleTestModel sends the chosen model a short message with no host data.
func (s *Server) handleTestModel(r *http.Request) (int, any) {
	p, err := s.provider(r.Context())
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if _, err := p.Complete(ctx, ai.Request{System: "You are a connectivity test.", User: "Reply with the single word OK.", MaxTokens: 1024}); err != nil {
		return http.StatusBadGateway, apiError("the model did not answer: " + err.Error())
	}
	return http.StatusOK, map[string]any{"model": p.Name()}
}
