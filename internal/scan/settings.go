package scan

// What a person sets on the dashboard's Settings page is kept in the
// database and overrides the config file, for the dashboard, the command
// line and the MCP server alike.

import (
	"context"
	"encoding/json"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Setting names.
const (
	SettingAlerts      = "alerts"       // JSON config.Alerts
	SettingRedact      = "redact"       // "on" or "off"
	SettingSaveAnswers = "save_answers" // "auto" or "on_request"
	SettingRetention   = "retention"    // "90d"; "0" keeps everything
	SettingModel       = "ai_model"     // JSON config.AI; its Redact is ignored
	// The optional slow scan steps, each "on" or "off".
	SettingMemoryChecks = "memory_checks"
	SettingSUIDSearch   = "suid_search"
	SettingPackageCheck = "package_check"
)

// Effective returns cfg with the person's settings applied. cfg is not
// changed. A setting that cannot be read leaves the config file's value,
// which for masking means a failure never turns it off.
func Effective(ctx context.Context, st *store.Store, cfg *config.Config) *config.Config {
	out := *cfg
	if st == nil {
		return &out
	}
	get := func(name string) string {
		v, err := st.Setting(ctx, name)
		if err != nil {
			return ""
		}
		return v
	}
	if v := get(SettingAlerts); v != "" {
		var a config.Alerts
		if json.Unmarshal([]byte(v), &a) == nil && a.Check() == nil {
			out.Alerts = a
		}
	}
	if v := get(SettingModel); v != "" {
		var m config.AI
		if json.Unmarshal([]byte(v), &m) == nil {
			m.Redact = out.AI.Redact
			out.AI = m
		}
	}
	switch get(SettingRedact) {
	case "on":
		out.AI.Redact = true
	case "off":
		out.AI.Redact = false
	}
	for name, step := range map[string]*bool{SettingMemoryChecks: &out.Scan.MemoryChecks, SettingSUIDSearch: &out.Scan.SUIDSearch, SettingPackageCheck: &out.Scan.PackageCheck} {
		switch get(name) {
		case "on":
			*step = true
		case "off":
			*step = false
		}
	}
	if v := get(SettingSaveAnswers); v == "auto" || v == "on_request" {
		out.MCP.SaveAnswers = v
	}
	if v := get(SettingRetention); v != "" {
		if _, err := store.ParseRetention(v); err == nil {
			out.Store.Retention = v
		}
	}
	return &out
}
