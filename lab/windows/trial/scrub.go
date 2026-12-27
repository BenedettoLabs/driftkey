package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// The results are public, and other programs on the runner may have been
// started with credentials of the job. Everything that is saved or printed
// goes through scrub first.
var (
	secretToken = regexp.MustCompile(`eyJ[\w-]{10,}(?:\.[\w-]+)*|(?:gh[a-z]_|github_pat_)\w{10,}`)
	secretFlag  = regexp.MustCompile(`(?i)([\w-]*(?:token|secret|password|passwd|pwd|api_?key|accesskey|jitconfig|credentials?|\bsig)["']?(?:\s*[=:]\s*|\s+))("[^"]*"|'[^']*'|[^\s"'<&;]+)`)
	longRun     = regexp.MustCompile(`[A-Za-z0-9+/_=-]{40,}`)
	hexOnly     = regexp.MustCompile(`^(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$`)
)

func redacted(s string) string { return fmt.Sprintf("REDACTED(%d)", len(s)) }

func scrub(s string) string {
	s = secretToken.ReplaceAllStringFunc(s, redacted)
	s = secretFlag.ReplaceAllStringFunc(s, func(m string) string {
		p := secretFlag.FindStringSubmatch(m)
		// "password required" in prose is not a value: without = or : only a
		// command line flag counts.
		if !strings.ContainsAny(p[1], "=:") && !strings.HasPrefix(p[1], "-") {
			return m
		}
		return p[1] + redacted(p[2])
	})
	return longRun.ReplaceAllStringFunc(s, func(m string) string {
		// File hashes, and the public keys this program made, are wanted.
		if hexOnly.MatchString(m) || strings.HasPrefix(m, "AAAA") {
			return m
		}
		if strings.ContainsAny(m, "0123456789") && strings.ToLower(m) != m && strings.ToUpper(m) != m {
			return redacted(m)
		}
		return m
	})
}

// scrubAll scrubs every text in a test's details, whatever their type.
func scrubAll(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return err.Error()
	}
	var plain any
	if err := json.Unmarshal(raw, &plain); err != nil {
		return err.Error()
	}
	var walk func(any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			return scrub(v)
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case map[string]any:
			for k := range v {
				v[k] = walk(v[k])
			}
		}
		return v
	}
	return walk(plain)
}

// scrubRows scrubs a collector's raw output. The command lines of programs
// that are not part of Windows are dropped whole.
func scrubRows(id, out string) string {
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if f := strings.Split(l, "\t"); id == "win-processes" && f[0] == "proc" && len(f) == 9 {
			cmd := strings.TrimSuffix(f[8], "\r")
			if cmd != "" && !strings.HasPrefix(strings.ToLower(f[6]), `c:\u005cwindows\u005c`) {
				f[8] = redacted(cmd) + strings.TrimPrefix(f[8], cmd)
				l = strings.Join(f, "\t")
			}
		}
		// Field by field, so that no pattern reaches over a tab.
		f := strings.Split(l, "\t")
		for j := range f {
			// An encoded backslash would look like part of the text after it.
			f[j] = strings.ReplaceAll(scrub(strings.ReplaceAll(f[j], `\u005c`, "\x01")), "\x01", `\u005c`)
		}
		lines[i] = strings.Join(f, "\t")
	}
	return strings.Join(lines, "\n")
}
