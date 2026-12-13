package ui

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// The frontend must stay free of ways to run or inject data as code, and of
// external resources (the CSP would block them anyway).
func TestStaticFilesAreSafe(t *testing.T) {
	banned := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"innerHTML assignment with data", regexp.MustCompile(`\.(inner|outer)HTML\s*(\+?=)\s*[^'"\s;]`)},
		{"insertAdjacentHTML", regexp.MustCompile(`insertAdjacentHTML`)},
		{"eval", regexp.MustCompile(`\beval\s*\(`)},
		{"new Function", regexp.MustCompile(`new\s+Function\b`)},
		{"document.write", regexp.MustCompile(`document\.write`)},
		{"external url", regexp.MustCompile(`https?://`)},
		{"inline handler", regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*["']`)},
	}
	n := 0
	err := fs.WalkDir(staticFiles, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := staticFiles.ReadFile(p)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			code := stripComment(line)
			for _, bn := range banned {
				if bn.re.MatchString(code) {
					t.Errorf("%s:%d: %s: %s", p, i+1, bn.name, strings.TrimSpace(line))
				}
			}
		}
		return nil
	})
	if err != nil || n < 3 {
		t.Fatalf("walk: %v (%d files)", err, n)
	}
}

func stripComment(line string) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") {
		return ""
	}
	if i := strings.Index(line, " // "); i >= 0 {
		return line[:i]
	}
	return line
}
