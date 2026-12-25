package collect

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Files other than shell startup files that the system runs code from by
// itself (PAM, the SSH server, udev, login messages, package hooks, cron
// script folders, at jobs) are WatchedFiles too.

const (
	maxAutorunLines = 400
	// autorunMore is the script's mark for files left out.
	autorunMore = "#MORE"
)

var errAutorunMore = errors.New("more than 500 files that the system runs, the rest are not listed")

// AutorunFiles reads the files the system runs code from by itself.
func AutorunFiles(ctx context.Context, t transport.Transport) ([]WatchedFile, error) {
	out, err := runOK(ctx, t, transport.AutorunFiles())
	if out == nil {
		return nil, err
	}
	files, perr := ParseAutorunFiles(out)
	return files, errors.Join(err, perr)
}

// ParseAutorunFiles parses the autorun script's output. Values that look like
// secrets are masked in the lines; the hash still covers the whole file.
func ParseAutorunFiles(out []byte) ([]WatchedFile, error) {
	var (
		files []WatchedFile
		err   error
	)
	for _, sec := range parseSections(out) {
		if sec.Name == autorunMore {
			err = errAutorunMore
		}
		// The mark that too many files follow is not one of the last file's lines.
		if len(sec.Lines) == 0 || sec.Name == autorunMore {
			continue
		}
		f := strings.Fields(sec.Lines[0])
		if len(f) < 3 || f[0] != "#DK" || !isHex(f[1], 64) {
			continue
		}
		size, serr := strconv.ParseInt(f[2], 10, 64)
		if serr != nil || size < 0 {
			continue
		}
		wf := WatchedFile{Path: clean(sec.Name), SHA256: f[1], Size: size, Lines: []string{}}
		if len(f) >= 4 {
			wf.Owner, wf.Mode = splitOwnerMode(f[3])
		}
		for _, l := range sec.Lines[1:] {
			if len(wf.Lines) >= maxAutorunLines {
				break
			}
			if l = strings.TrimSpace(clean(l)); l == "" {
				continue
			}
			if r := []rune(l); len(r) > maxFileLine {
				l = string(r[:maxFileLine])
			}
			wf.Lines = append(wf.Lines, maskSecrets(l))
		}
		files = append(files, wf)
	}
	return files, err
}

var secretPatterns = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}`), "${1} ***"},
	// A value that starts with "$" or "/" names where the secret is, not the secret.
	{regexp.MustCompile(`(?i)((?:password|passwd|passphrase|secret|token|api_?key|access_?key|authorization|_pwd)[a-z0-9_-]*["']?\s*[=:]\s*["']?)[^\s;"'$/|&)<>][^\s;"'|&)<>]*`), "${1}***"},
	{regexp.MustCompile(`(?i)(--(?:password|passwd|token|secret|api-key)\s+["']?)[^\s;"'$/|&-][^\s;"'|&]*`), "${1}***"},
	{regexp.MustCompile(`(://[^/\s:@"']+:)[^@\s/"']+@`), "${1}***@"},
	{regexp.MustCompile(`((?:^|\s)(?:-u|--user)[\s=]+["']?[^\s:"'$]+:)[^\s"'$]+`), "${1}***"},
}

func maskSecrets(l string) string {
	for _, p := range secretPatterns {
		l = p.re.ReplaceAllString(l, p.with)
	}
	return l
}

// RiskyShell matches shell startup or sudo lines that attackers write:
// downloads piped to a shell, network redirections, decoders, programs in
// temporary folders, preloads, and command hooks.
var RiskyShell = regexp.MustCompile(`(?i)((curl|wget)\b[^|]*\|\s*(ba|z|da)?sh\b|/dev/(tcp|udp)/|\bnc(at)?\s+-[a-z]*e\b|\bsocat\b|base64\s+(-d|--decode)|/tmp/|/dev/shm/|/var/tmp/|LD_PRELOAD|PROMPT_COMMAND|trap\s+.*\bDEBUG\b|\balias\s+(sudo|su|ssh|passwd)=)`)

// maskShellLine is maskSecrets for a line of shell. A line is left as it is
// when masking would take away part of a command and not a secret, so that
// calling a command a password does not hide it.
func maskShellLine(l string) string {
	m := maskSecrets(l)
	if RiskyShell.MatchString(l) && !RiskyShell.MatchString(m) ||
		strings.Count(l, "`") != strings.Count(m, "`") || strings.Count(l, "$(") != strings.Count(m, "$(") {
		return l
	}
	return m
}
