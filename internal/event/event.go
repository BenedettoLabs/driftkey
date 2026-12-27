// Package event defines what Driftkey hands to other programs about findings:
// the lines of `scan --format jsonl` and the finding fields of webhook alerts.
// Everything here may have come from a compromised host, so every string is
// masked, kept to one line and bounded before it leaves.
package event

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/ai"
)

// SchemaVersion goes up when a field is removed, renamed or changes meaning.
// Adding a field does not change it.
const SchemaVersion = 1

// Event types.
const (
	TypeFinding = "finding"
	TypeSummary = "scan_summary"
)

// Scan statuses.
const (
	StatusOK     = "ok"
	StatusFailed = "failed"
)

// Size limits, in bytes before the "…" that marks a cut.
const (
	MaxName     = 256
	MaxTitle    = 300
	MaxDetail   = 1000
	MaxValue    = 1000
	MaxEvidence = 8192 // all keys and values of one finding
	maxFields   = 32
	maxKey      = 64
	maxErrors   = 20
	maxError    = 500
)

// Finding is one finding of one scan.
type Finding struct {
	SchemaVersion int               `json:"schema_version"`
	Type          string            `json:"type"`
	ScanID        int64             `json:"scan_id"`
	Host          string            `json:"host"`
	Hostname      string            `json:"hostname"`
	ScannedAt     time.Time         `json:"scanned_at"`
	CheckID       string            `json:"check_id"`
	Technique     string            `json:"technique"`
	TechniqueName string            `json:"technique_name,omitempty"`
	Severity      string            `json:"severity"`
	Title         string            `json:"title"`
	Detail        string            `json:"detail"`
	Evidence      map[string]string `json:"evidence"`
	// BaselineStatus is "new" (not decided), "suspicious" or "baselined".
	BaselineStatus string `json:"baseline_status"`
	// Active is false for findings the person accepted into the baseline.
	Active bool `json:"active"`
	// New says no earlier stored scan of the host reported this finding key.
	New        bool      `json:"new"`
	FirstSeen  time.Time `json:"first_seen"`
	FindingKey string    `json:"finding_key"`
}

// Counts is the number of active findings at each severity.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Add counts one finding.
func (c *Counts) Add(severity string) {
	switch severity {
	case "critical":
		c.Critical++
	case "high":
		c.High++
	case "medium":
		c.Medium++
	case "low":
		c.Low++
	case "info":
		c.Info++
	}
}

// Summary ends one host's events. A host that could not be scanned has only
// this, with status "failed".
type Summary struct {
	SchemaVersion int       `json:"schema_version"`
	Type          string    `json:"type"`
	ScanID        int64     `json:"scan_id"`
	Host          string    `json:"host"`
	Hostname      string    `json:"hostname,omitempty"`
	Status        string    `json:"status"`
	Error         string    `json:"error,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	CollectedAt   time.Time `json:"collected_at,omitzero"`
	DurationMS    int64     `json:"duration_ms"`
	Root          bool      `json:"root"`
	Mode          string    `json:"mode,omitempty"`
	// CollectorErrors lists what the scan could not read.
	CollectorErrors []string `json:"collector_errors"`
	Findings        Counts   `json:"findings"`
	KnownFindings   int      `json:"known_findings"`
}

// Line keeps text on one line, drops control characters and bounds it.
func Line(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r):
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

// Text masks secrets and then applies Line, in that order, so a cut cannot
// leave part of a secret that no longer looks like one.
func Text(s string, n int) string { return Line(ai.Redact(s), n) }

// Errors bounds the collector errors of a scan.
func Errors(errs []string) []string {
	out := []string{}
	for i, e := range errs {
		if i == maxErrors {
			break
		}
		out = append(out, Text(e, maxError))
	}
	return out
}

// Evidence masks and bounds the facts behind a finding. Empty values are
// left out; past MaxEvidence the remaining keys, in order, are dropped.
func Evidence(in map[string]string) map[string]string {
	keys := make([]string, 0, len(in))
	for k, v := range in {
		if v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := map[string]string{}
	size := 0
	for _, k := range keys {
		name, v := Text(k, maxKey), Text(in[k], MaxValue)
		if size += len(name) + len(v); size > MaxEvidence || len(out) == maxFields {
			break
		}
		out[name] = v
	}
	return out
}

// Key identifies a finding across scans, for deduplication: the same check
// finding the same thing on the same host gives the same value. It is a hash,
// taken of masked text, so it shows nothing of what was found.
func Key(host, checkID, key, title string) string {
	if key == "" {
		key = title
	}
	sum := sha256.Sum256([]byte(host + "\x00" + checkID + "\x00" + ai.Redact(key)))
	return hex.EncodeToString(sum[:16])
}

// techniques names the MITRE ATT&CK techniques Driftkey's checks report.
var techniques = map[string]string{
	"T1014":     "Rootkit",
	"T1036":     "Masquerading",
	"T1036.004": "Masquerade Task or Service",
	"T1053.003": "Cron",
	"T1053.002": "At",
	"T1055":     "Process Injection",
	"T1055.001": "Dynamic-link Library Injection",
	"T1055.008": "Ptrace System Calls",
	"T1059":     "Command and Scripting Interpreter",
	"T1059.004": "Unix Shell",
	"T1070":     "Indicator Removal",
	"T1070.002": "Clear Linux or Mac System Logs",
	"T1070.003": "Clear Command History",
	"T1070.004": "File Deletion",
	"T1562.001": "Disable or Modify Tools",
	"T1098":     "Account Manipulation",
	"T1098.004": "SSH Authorized Keys",
	"T1036.005": "Match Legitimate Resource Name or Location",
	"T1554":     "Compromise Host Software Binary",
	"T1556.003": "Pluggable Authentication Modules",
	"T1110":     "Brute Force",
	"T1105":     "Ingress Tool Transfer",
	"T1136.001": "Local Account",
	"T1040":     "Network Sniffing",
	"T1205.002": "Socket Filters",
	"T1222.002": "Linux and Mac File and Directory Permissions Modification",
	"T1505.003": "Web Shell",
	"T1053.005": "Scheduled Task",
	"T1059.001": "PowerShell",
	"T1070.001": "Clear Windows Event Logs",
	"T1204.002": "Malicious File",
	"T1543.003": "Windows Service",
	"T1546.003": "Windows Management Instrumentation Event Subscription",
	"T1546.008": "Accessibility Features",
	"T1546.010": "AppInit DLLs",
	"T1546.012": "Image File Execution Options Injection",
	"T1547.001": "Registry Run Keys / Startup Folder",
	"T1547.004": "Winlogon Helper DLL",
	"T1543.002": "Systemd Service",
	"T1546.004": "Unix Shell Configuration Modification",
	"T1546":     "Event Triggered Execution",
	"T1546.016": "Installer Packages",
	"T1546.017": "Udev Rules",
	"T1547.006": "Kernel Modules and Extensions",
	"T1548.001": "Setuid and Setgid",
	"T1548.003": "Sudo and Sudo Caching",
	"T1564":     "Hide Artifacts",
	"T1564.013": "Bind Mounts",
	"T1610":     "Deploy Container",
	"T1611":     "Escape to Host",
	"T1133":     "External Remote Services",
	"T1552.001": "Credentials In Files",
	"T1571":     "Non-Standard Port",
	"T1574.006": "Dynamic Linker Hijacking",
}

// TechniqueName is the technique's name, or empty if not known here.
func TechniqueName(id string) string { return techniques[id] }
