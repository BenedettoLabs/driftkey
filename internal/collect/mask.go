package collect

// Scans saved by an older version hold shell startup lines as the host wrote
// them. Rather than rewrite the records, what is read from the store is
// masked here, so every page, report, export and AI request shows the same.

import (
	"bytes"
	"encoding/json"
	"strings"
)

// startupPath reports whether a watched file's lines are masked. Sudo rules
// and the preload list are not; see ParseWatchedFiles.
func startupPath(p string) bool {
	return p != "/etc/ld.so.preload" && p != "/etc/sudoers" && !strings.HasPrefix(p, "/etc/sudoers.d/")
}

func maskText(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = maskShellLine(l)
	}
	return strings.Join(lines, "\n")
}

// MaskStored masks the file lines in a stored JSON record: the "lines" or
// "content" beside a "path", and the lines listed in a saved report. A record
// with nothing to mask is returned byte for byte, so that fingerprints of it
// do not change.
func MaskStored(raw []byte) []byte {
	if !bytes.Contains(raw, []byte(`"lines"`)) && !bytes.Contains(raw, []byte(`"content"`)) && !bytes.Contains(raw, []byte(`**lines:**`)) {
		return raw
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return raw
	}
	changed := false
	mask := func(s string) string {
		m := maskText(s)
		changed = changed || m != s
		return m
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			path, _ := x["path"].(string)
			for k, e := range x {
				switch s := e.(type) {
				case string:
					if path != "" && startupPath(path) && (k == "lines" || k == "content") {
						x[k] = mask(s)
					} else if k == "report" {
						x[k] = maskReport(s, mask)
					}
				case []any:
					if path != "" && startupPath(path) && k == "lines" {
						for i := range s {
							if l, ok := s[i].(string); ok {
								s[i] = mask(l)
							}
						}
						continue
					}
					walk(e)
				default:
					walk(e)
				}
			}
		}
	}
	walk(v)
	if !changed {
		return raw
	}
	out, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return out
}

// maskReport masks the evidence lines a saved report lists.
func maskReport(s string, mask func(string) string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "- **lines:** ") {
			lines[i] = mask(l)
		}
	}
	return strings.Join(lines, "\n")
}
