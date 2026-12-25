package collect

import (
	"strings"
	"testing"
)

func TestMaskStored(t *testing.T) {
	// Nothing to mask: the very same bytes, so fingerprints hold.
	for _, raw := range []string{
		`{"path":"/root/.bashrc","content":"alias ll='ls -l'", "size":"9"}`,
		`{"path":"/etc/sudoers","content":"Defaults passwd=abc123"}`,
		`{"path":"/etc/sudoers.d/a","lines":["password=abc123"]}`,
		`{"content":"password=abc123"}`,
		`{"path":"/root/.bashrc","content":"export TOKEN=***"}`,
		`not json "content"`,
	} {
		if got := string(MaskStored([]byte(raw))); got != raw {
			t.Errorf("changed %s to %s", raw, got)
		}
	}
	for _, raw := range []string{
		`{"path":"/root/.bashrc","content":"ls\nexport TOKEN=abc123"}`,
		`{"evidence":{"path":"/etc/profile","lines":"export TOKEN=abc123"},"n":12345678901234567}`,
		`{"files":[{"path":"/etc/environment","lines":["TOKEN=abc123"]}]}`,
		`[{"kind":"file","data":{"path":"/etc/bashrc","content":"TOKEN=abc123"}}]`,
		`{"report":"## Appendix\n\n- **lines:** export TOKEN=abc123\n"}`,
	} {
		got := string(MaskStored([]byte(raw)))
		if strings.Contains(got, "abc123") || !strings.Contains(got, "***") {
			t.Errorf("%s gave %s", raw, got)
		}
		if strings.Contains(raw, "12345678901234567") && !strings.Contains(got, "12345678901234567") {
			t.Errorf("number changed: %s", got)
		}
	}
}
