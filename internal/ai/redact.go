package ai

import "regexp"

// redactions mask secrets before any text leaves for a model. They aim at
// what turns up in process command lines, cron jobs and unit files.
var redactions = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), "[REDACTED PRIVATE KEY]"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "[REDACTED AWS KEY]"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`), "[REDACTED TOKEN]"},
	{regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`), "[REDACTED TOKEN]"},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`), "[REDACTED KEY]"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[REDACTED JWT]"},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}`), "$1 [REDACTED]"},
	// user:password@ in URLs
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+):[^\s@/]+@`), "$1:[REDACTED]@"},
	// name=value and --name value for secret-sounding names
	{regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|apikey|api_key|api-key|access_key|private_key)[A-Za-z0-9_.-]*)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"';&|\[][^\s"';&|]*)`), "$1$2[REDACTED]"},
	{regexp.MustCompile(`(?i)(--?[A-Za-z0-9_-]*(?:password|passwd|secret|token|apikey|api-key)[A-Za-z0-9_-]*)(\s+)([^\s\[-][^\s]*)`), "$1$2[REDACTED]"},
	{regexp.MustCompile(`(\s-p)(\S{3,})`), "$1[REDACTED]"}, // mysql -pSECRET
}

// Redact masks secrets in s.
func Redact(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.with)
	}
	return s
}
