package config

import (
	"fmt"
	"net"
	"net/url"
)

// Alerts says where to send word of new findings from scheduled scans.
// Passwords and webhook addresses are secrets, so they are named by
// environment variable rather than written in the file.
type Alerts struct {
	// MinSeverity is the least severe finding worth sending: low, medium,
	// high or critical. Empty means medium.
	MinSeverity string        `yaml:"min_severity"`
	Email       *EmailAlert   `yaml:"email"`
	Slack       *HookAlert    `yaml:"slack"`
	Teams       *HookAlert    `yaml:"teams"`
	Webhook     *WebhookAlert `yaml:"webhook"`
}

// EmailAlert sends mail through an SMTP server.
type EmailAlert struct {
	Host        string   `yaml:"host"`
	Port        int      `yaml:"port"`
	Username    string   `yaml:"username"`
	PasswordEnv string   `yaml:"password_env"`
	From        string   `yaml:"from"`
	To          []string `yaml:"to"`
	// TLS is "starttls" (the default), "tls" or "none" for a local relay.
	TLS string `yaml:"tls"`
}

// HookAlert is a chat webhook whose address is in an environment variable.
type HookAlert struct {
	URLEnv string `yaml:"url_env"`
	// URL is set only from the dashboard, which keeps it in the database.
	URL string `yaml:"-"`
}

// WebhookAlert posts JSON to any service.
type WebhookAlert struct {
	URL    string `yaml:"url"`
	URLEnv string `yaml:"url_env"`
	// SecretEnv names a key used to sign each request.
	SecretEnv string `yaml:"secret_env"`
	// Evidence also sends each finding's masked evidence, such as command
	// lines and paths. Off unless the person turns it on, since it sends
	// more of what was collected off this computer.
	Evidence bool `yaml:"evidence"`
}

// Destinations names the configured destinations.
func (a Alerts) Destinations() []string {
	out := []string{}
	if a.Email != nil {
		out = append(out, "email")
	}
	if a.Slack != nil {
		out = append(out, "slack")
	}
	if a.Teams != nil {
		out = append(out, "teams")
	}
	if a.Webhook != nil {
		out = append(out, "webhook")
	}
	return out
}

// Check reports whether the destinations are complete.
func (a Alerts) Check() error { return a.validate() }

func (a Alerts) validate() error {
	switch a.MinSeverity {
	case "", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("alerts.min_severity must be low, medium, high or critical, got %q", a.MinSeverity)
	}
	if e := a.Email; e != nil {
		if e.Host == "" || e.From == "" || len(e.To) == 0 {
			return fmt.Errorf("alerts.email needs host, from and to")
		}
		switch e.TLS {
		case "", "starttls", "tls":
		case "none":
			if ip := net.ParseIP(e.Host); e.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return fmt.Errorf("alerts.email.tls none is only allowed for a relay on this computer")
			}
		default:
			return fmt.Errorf("alerts.email.tls must be starttls, tls or none")
		}
	}
	if a.Slack != nil && a.Slack.URLEnv == "" && a.Slack.URL == "" {
		return fmt.Errorf("alerts.slack needs url_env")
	}
	if a.Teams != nil && a.Teams.URLEnv == "" && a.Teams.URL == "" {
		return fmt.Errorf("alerts.teams needs url_env")
	}
	if w := a.Webhook; w != nil {
		if (w.URL == "") == (w.URLEnv == "") {
			return fmt.Errorf("alerts.webhook needs url or url_env, not both")
		}
		if w.URL != "" {
			if _, err := url.Parse(w.URL); err != nil {
				return fmt.Errorf("alerts.webhook.url is not a URL")
			}
		}
	}
	return nil
}
