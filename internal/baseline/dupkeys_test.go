package baseline

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// lines builds one key listed once for each argument, which is that line's
// options separated by spaces.
func lines(opts ...string) []collect.AuthKey {
	var out []collect.AuthKey
	for _, o := range opts {
		out = append(out, collect.AuthKey{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519",
			Fingerprint: "SHA256:aaa", Options: strings.Fields(o)})
	}
	return out
}

func keyItem(t *testing.T, keys []collect.AuthKey) Item {
	t.Helper()
	items := Derive(collect.Facts{Keys: keys}, nil)
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	return items[0]
}

func TestDuplicateKeyLines(t *testing.T) {
	const limited = `restrict command="/bin/backup"`
	for _, c := range []struct {
		name     string
		old, cur []string
		severity checks.Severity // empty: no finding
	}{
		{"identical duplicate", []string{limited}, []string{limited, limited}, ""},
		{"same options in another order", []string{"no-pty restrict"}, []string{"no-pty restrict", "restrict no-pty"}, ""},
		{"unrestricted copy below", []string{limited}, []string{limited, ""}, checks.High},
		{"unrestricted copy above", []string{limited}, []string{"", limited}, checks.High},
		{"unrestricted below from=", []string{"from=10.0.0.1"}, []string{"from=10.0.0.1", ""}, checks.High},
		{"other command below", []string{limited}, []string{limited, "restrict command=/bin/sh"}, checks.High},
		{"other network below", []string{"from=10.0.0.1"}, []string{"from=10.0.0.1", "from=*"}, checks.High},
		{"certificate authority added", []string{""}, []string{"", "cert-authority"}, checks.High},
		{"tighter copy below", []string{""}, []string{"", limited}, ""},
		{"tighter copy of a limited line", []string{"restrict"}, []string{"restrict", "restrict no-pty"}, ""},
		{"known lines reordered below the first", []string{"from=a", "from=b", ""}, []string{"from=a", "", "from=b"}, ""},
		{"unrestricted line moved first", []string{limited, ""}, []string{"", limited}, checks.High},
		{"duplicate removed", []string{limited, ""}, []string{limited}, ""},
		{"duplicates already known", []string{limited, ""}, []string{limited, "", ""}, ""},
	} {
		old, cur := keyItem(t, lines(c.old...)), keyItem(t, lines(c.cur...))
		if old.Key != cur.Key {
			t.Errorf("%s: key changed", c.name)
		}
		if got := Changed(old, cur); got != (c.severity != "") {
			t.Errorf("%s: changed = %v", c.name, got)
			continue
		}
		if c.severity == "" {
			continue
		}
		f, ok := DriftFinding(cur, &old)
		if !ok || f.CheckID != CheckSSHKey || f.Severity != c.severity || f.Evidence["other_hash"] != "" {
			t.Errorf("%s: %+v", c.name, f)
		}
	}
}

// A baseline taken before duplicates were recorded holds only the first
// line's data. Ordinary duplicates leave that data as it was.
func TestDuplicateKeyUpgrade(t *testing.T) {
	old := Item{Kind: KindSSHKey, Data: keyData(lines("restrict")[0])}
	cur := keyItem(t, lines("restrict", "restrict"))
	if fmt.Sprint(cur.Data) != fmt.Sprint(old.Data) || Changed(old, cur) {
		t.Errorf("ordinary duplicates changed the item: %v", cur.Data)
	}
	if !Changed(old, keyItem(t, lines("restrict", ""))) {
		t.Error("a wider line the old baseline never saw is not reported")
	}
}

func TestManyDuplicateKeyLines(t *testing.T) {
	var opts []string
	for i := range 4000 {
		opts = append(opts, fmt.Sprintf("restrict command=%05d%s", i, strings.Repeat("x", 100)))
	}
	old := keyItem(t, lines(opts...))
	if n := len(old.Data["other_options"]); n > maxLimitSets*(maxOptions+2) || old.Data["other_more"] == "" {
		t.Fatalf("not bounded: %d", n)
	}
	if Changed(old, keyItem(t, lines(opts...))) {
		t.Error("the same lines read as changed")
	}
	// A line hidden behind the others is still noticed.
	if !Changed(old, keyItem(t, lines(append(slices.Clone(opts), "zz-unknown")...))) {
		t.Error("a line past the kept ones is missed")
	}
	long := keyItem(t, lines("", "command="+strings.Repeat("y", maxOptions+1)))
	if long.Data["other_options"] != "" || long.Data["other_more"] == "" {
		t.Errorf("a long line is kept: %d", len(long.Data["other_options"]))
	}
}
