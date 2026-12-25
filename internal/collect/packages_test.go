package collect

import (
	"strconv"
	"strings"
	"testing"
)

func TestParseChangedPrograms(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	row := func(path string) string {
		return "changed\t" + path + "\t" + path + "\topenssh-server\t\t396153\t1797935256\t1797935257\t0\t755\t" + sha + "\telf\n"
	}
	list, err := ParseChangedPrograms([]byte("#OK 2543\n" + row("/usr/sbin/sshd") + "#END\n"))
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	p := list[0]
	if p.Path != "/usr/sbin/sshd" || p.Real != "" || p.Package != "openssh-server" || p.Size != 396153 || p.UID != 0 ||
		p.Mode != "755" || p.SHA256 != sha || p.Kind != "elf" || p.Changed.Unix() != 1797935257 {
		t.Errorf("got %+v", p)
	}

	// No package database is how some hosts are, not a failed scan.
	if list, err := ParseChangedPrograms([]byte("#SKIP nodb\n#END\n")); err != nil || len(list) != 0 {
		t.Errorf("nodb: %v %v", list, err)
	}
	for _, in := range []string{"#CAP busy\n#END\n", "#CAP unread\n#END\n", "#SKIP tools\n#END\n", "#SKIP format\n#END\n", "#OK 3\n#CAP time\n#END\n", "#OK 3\n", ""} {
		if _, err := ParseChangedPrograms([]byte(in)); err == nil {
			t.Errorf("%q counts as a full comparison", in)
		}
	}
}

func TestParseChangedProgramsHostile(t *testing.T) {
	var many strings.Builder
	for i := range 5000 {
		many.WriteString("changed\t/usr/bin/" + strconv.Itoa(i) + "\t\t\t\t\t\t\t\t\t\t\n")
	}
	for name, in := range map[string]string{
		"few fields":     "changed\t/usr/bin/x\n",
		"relative":       "changed\tusr/bin/x\tx\tp\t\t1\t1\t1\t0\t755\tzz\telf\n",
		"extra fields":   "changed\t/x\t/x\tp\t\t1\t1\t1\t0\t755\tzz\telf\tmore\n",
		"unknown record": "deleted\t/x\t/x\tp\t\t1\t1\t1\t0\t755\tzz\telf\n",
		"unknown note":   "#SKIP \x1b[31mred\n#CAP $(id)\n",
	} {
		if list, err := ParseChangedPrograms([]byte(in + "#END\n")); len(list) != 0 || err != nil {
			t.Errorf("%s: %v %v", name, list, err)
		}
	}
	list, err := ParseChangedPrograms([]byte(many.String() + "#END\n"))
	if len(list) != maxChangedPrograms || err == nil {
		t.Errorf("no cap: %d %v", len(list), err)
	}
	list, _ = ParseChangedPrograms([]byte("changed\t/usr/bin/\x1b]0;x\x07a\t/r\tp\x00q\t\t-9\t99999999999999999999\t-1\t-5\t9999999\tnothex\tpwned\n#END\n"))
	if len(list) != 1 || strings.ContainsAny(list[0].Path+list[0].Package, "\x1b\x07\x00") || list[0].UID != -1 ||
		list[0].Mode != "" || list[0].SHA256 != "" || list[0].Kind != "other" || !list[0].Modified.IsZero() {
		t.Errorf("got %+v", list)
	}
}
