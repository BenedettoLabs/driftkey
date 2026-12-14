package transport

import (
	"context"
	"strconv"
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

// Probe connects to a target and reports whether scanning it will work.
func Probe(ctx context.Context, target Target, opts SSHOptions) (ProbeResult, error) {
	var r ProbeResult
	t, err := DialSSH(ctx, target, opts)
	if err != nil {
		return r, err
	}
	defer t.Close()
	r.Hostname = printable(t.OS().Hostname)
	if s, ok := t.(*sshTransport); ok {
		r.Root = s.useSudo
	}
	if res, err := t.Run(ctx, UserID()); err == nil {
		if uid, err := strconv.Atoi(strings.TrimSpace(string(res.Stdout))); err == nil && uid == 0 {
			r.Root = true
		}
	}
	if res, err := t.Run(ctx, OSRelease()); err == nil && res.ExitCode == 0 {
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				r.Distro = printable(strings.Trim(v, `"'`))
				break
			}
		}
	}
	return r, nil
}

// printable bounds text from a target and drops control characters.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 100 {
		s = strings.ToValidUTF8(s[:100], "")
	}
	return s
}
