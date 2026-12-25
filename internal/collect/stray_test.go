package collect

import (
	"strings"
	"testing"
)

func TestParseStrayPrograms(t *testing.T) {
	sha, set := strings.Repeat("a", 64), strings.Repeat("b", 64)
	line := "stray\t/usr/bin/python\t/opt/evil\t1\t12\t1700000000\t1700000001\t0\t755\t" + sha + "\telf\n"
	got, err := ParseStrayPrograms([]byte("#OK 5\n#SET 1 " + set + "\n" + line + line + "stray\tno\n" + "stray\t/x\t--help\t0\t\t\t\t-1\tz\tzz\tweird\n#END\n"))
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	if p := got[0]; !p.Taken || p.Real != "/opt/evil" || p.Size != 12 || p.UID != 0 || p.Mode != "755" || p.SHA256 != sha || p.Kind != "elf" || p.Set != "" {
		t.Errorf("first: %+v", p)
	}
	if p := got[1]; p.Taken || p.Real != "" || p.UID != -1 || p.SHA256 != "" || p.Kind != "other" {
		t.Errorf("second: %+v", p)
	}
	for _, out := range []string{"", "#SKIP tools\n#END\n", "#SKIP format\n#END\n", "#CAP busy\n#END\n", line + "#CAP changed\n#END\n"} {
		if _, err := ParseStrayPrograms([]byte(out)); err == nil {
			t.Errorf("%q: no note", out)
		}
	}
	if _, err := ParseStrayPrograms([]byte("#SKIP nodb\n#END\n")); err != nil {
		t.Errorf("no package database: %v", err)
	}
	got, _ = ParseStrayPrograms([]byte("#SET 1 " + set + "\n" + line + "#CAP changed\n#END\n"))
	if got[0].Set != set {
		t.Errorf("set: %+v", got[0])
	}
}
