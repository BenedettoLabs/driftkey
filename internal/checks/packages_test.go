package checks

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestChangedProgram(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	for _, c := range []struct {
		p    collect.ChangedProgram
		want Severity
	}{
		{collect.ChangedProgram{Path: "/usr/sbin/sshd", Kind: "elf"}, Critical},
		{collect.ChangedProgram{Path: "/usr/bin/ls", Real: "/usr/lib/cargo/bin/coreutils/ls", Kind: "elf"}, Critical},
		{collect.ChangedProgram{Path: "/usr/lib/x86_64-linux-gnu/security/pam_unix.so", Kind: "elf"}, Critical},
		{collect.ChangedProgram{Path: "/usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10", Kind: "elf"}, Critical},
		{collect.ChangedProgram{Path: "/usr/bin/gzip", Kind: "elf"}, High},
		{collect.ChangedProgram{Path: "/usr/bin/pam_helper", Kind: "elf"}, High},
		{collect.ChangedProgram{Path: "/usr/bin/pdf2ps", Kind: "script"}, High},
		{collect.ChangedProgram{Path: "/usr/sbin/initctl", MovedTo: "/usr/sbin/initctl.real", Kind: "elf"}, Medium},
		{collect.ChangedProgram{Path: "/usr/sbin/sshd", MovedTo: "/usr/sbin/sshd.real", Kind: "script"}, Critical},
	} {
		c.p.SHA256 = sha
		got := changedProgram{}.Run(collect.Facts{Changed: []collect.ChangedProgram{c.p}})
		if len(got) != 1 || got[0].Severity != c.want || got[0].Evidence["path"] != c.p.Path {
			t.Errorf("%s: %+v, want %s", c.p.Path, got, c.want)
		}
	}
	odd := changedProgram{}.Run(collect.Facts{Changed: []collect.ChangedProgram{{Path: "/usr/bin/tac", Kind: "odd"}}})
	if len(odd) != 1 || odd[0].Severity != High || !strings.Contains(odd[0].Title, "not an ordinary") {
		t.Errorf("a pipe in place of a program: %+v", odd)
	}
	big := collect.ChangedProgram{Path: "/usr/lib/libcuda.so.1", Kind: "big", Size: 3 << 30}
	first := changedProgram{}.Run(collect.Facts{Changed: []collect.ChangedProgram{big}})
	big.Size++
	second := changedProgram{}.Run(collect.Facts{Changed: []collect.ChangedProgram{big}})
	if first[0].Severity != Medium || first[0].Key == second[0].Key {
		t.Errorf("a huge library: %+v then %+v", first, second)
	}
	moved := changedProgram{}.Run(collect.Facts{Changed: []collect.ChangedProgram{{Path: "/usr/bin/tool", Kind: "script", MovedTo: "/usr/bin/tool.real"}}})
	if moved[0].Severity != Medium || strings.Contains(moved[0].Detail, "It is a script now") {
		t.Errorf("a script put in place by dpkg-divert: %+v", moved)
	}
	if got := (changedProgram{}).Run(collect.Facts{}); len(got) != 0 {
		t.Errorf("nothing changed: %v", got)
	}
}

// Accepting one version must not accept the next one.
func TestChangedProgramKeyFollowsContent(t *testing.T) {
	key := func(sha string) string {
		return changedProgram{}.Run(collect.Facts{Changed: []collect.ChangedProgram{{Path: "/usr/bin/gzip", SHA256: sha}}})[0].Key
	}
	if a, b := key(strings.Repeat("a", 64)), key(strings.Repeat("b", 64)); a == b || a != key(strings.Repeat("a", 64)) {
		t.Errorf("keys %q %q", a, b)
	}
	_ = key("") // unknown hash
}

// Many at once are one finding, but noise does not hide a replaced sshd.
func TestChangedProgramMany(t *testing.T) {
	f := collect.Facts{Changed: []collect.ChangedProgram{{Path: "/usr/sbin/sshd", Kind: "elf"}}}
	for i := range 60 {
		f.Changed = append(f.Changed, collect.ChangedProgram{Path: "/usr/bin/tool" + strconv.Itoa(i), Kind: "elf"})
	}
	got := changedProgram{}.Run(f)
	if len(got) != 2 || got[0].Severity != Critical || got[1].Evidence["count"] != "60" {
		t.Fatalf("got %+v", got)
	}
	f.Changed[1].Set = "more changed, not listed"
	if again := (changedProgram{}).Run(f); again[1].Key == got[1].Key {
		t.Error("a change among those not listed keeps the key")
	}
	f.Changed[1].Set = ""
	f.Changed[5].SHA256 = "other"
	if again := (changedProgram{}).Run(f); again[1].Key == got[1].Key {
		t.Error("another change under the same key")
	}
}

// Changing harmless files along with a program must not hide it: what services
// run and scripts stay high, and the others are named with the latest first.
func TestChangedProgramAmongDecoys(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	f := collect.Facts{Processes: []collect.Process{{PID: 50, PPID: 1, Exe: "/usr/sbin/nginx"}, {PID: 51, PPID: 9, Exe: "/usr/bin/a01"}}}
	add := func(p, kind string, ago time.Duration) {
		f.Changed = append(f.Changed, collect.ChangedProgram{Path: p, Kind: kind, SHA256: strings.Repeat("a", 64), Changed: at.Add(-ago)})
	}
	for i := range 40 {
		add(fmt.Sprintf("/usr/bin/a%02d", i), "elf", time.Duration(i+1)*time.Hour)
	}
	add("/usr/bin/wget", "elf", 0)
	add("/usr/bin/which", "script", 90*time.Hour)
	add("/usr/sbin/nginx", "elf", 90*time.Hour)
	got := changedProgram{}.Run(f)
	high := map[string]bool{}
	for _, fd := range got[:len(got)-1] {
		high[fd.Evidence["path"]] = fd.Severity == High
	}
	if len(got) != 3 || !high["/usr/bin/which"] || !high["/usr/sbin/nginx"] {
		t.Fatalf("on their own: %v", high)
	}
	many := got[2]
	if many.Severity != Medium || many.Evidence["count"] != "43" || !strings.HasPrefix(many.Evidence["paths"], "/usr/bin/wget, /usr/bin/a00, ") ||
		!strings.Contains(many.Detail, "The 20 that changed last are listed; 21 more are not shown.") {
		t.Errorf("the rest: %+v", many)
	}
	// What happens to run must not make the finding a new one.
	f.Processes = nil
	if again := (changedProgram{}).Run(f); again[len(again)-1].Key != many.Key {
		t.Error("the key depends on what runs")
	}
	// Decoys that are scripts do not flood the alerts either.
	for i := range 300 {
		add(fmt.Sprintf("/usr/bin/s%03d", i), "script", time.Hour)
	}
	if n := len(changedProgram{}.Run(f)); n != maxAlone+1 {
		t.Errorf("%d findings", n)
	}
}
