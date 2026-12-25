package transport

import (
	"context"
	"strings"
	"unicode"
)

// ProbeResult is what a connection test learns about a host.
type ProbeResult struct {
	Hostname string `json:"hostname"`
	Distro   string `json:"distro"`
	// Root is true when checks will run with full visibility.
	Root bool `json:"root"`
}

// Probe reports whether scanning a connected host will work.
func Probe(ctx context.Context, t Transport) ProbeResult {
	r := ProbeResult{Hostname: printable(t.OS().Hostname), Root: t.OS().Root}
	if res, err := t.Run(ctx, OSRelease()); err == nil && res.ExitCode == 0 {
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				r.Distro = printable(strings.Trim(v, `"'`))
				break
			}
		}
	}
	return r
}

// printable bounds text from a target and drops control characters and marks
// that reorder text on screen.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 100 {
		s = strings.ToValidUTF8(s[:100], "")
	}
	return s
}
