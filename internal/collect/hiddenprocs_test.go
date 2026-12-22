package collect

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func TestParseHiddenProcesses(t *testing.T) {
	got, err := ParseHiddenProcesses([]byte("mount\t/proc/4321\t/tmp/a\\040b\\134\text4\t/dev/vda1\n" +
		"hidden\t200\t1000\t/sys/fs/cgroup/a/cgroup.procs\tsneaky\n#END\n"))
	want := []HiddenProc{
		{PID: 4321, Kind: "mount", MountPoint: "/proc/4321", Root: `/tmp/a b\`, FSType: "ext4", Source: "/dev/vda1"},
		{PID: 200, Kind: "unlisted", UID: 1000, Name: "sneaky", Cgroup: "/sys/fs/cgroup/a/cgroup.procs"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v %+v", err, got)
	}
}

func TestParseHiddenProcessesHostile(t *testing.T) {
	bad := strings.Join([]string{
		"mount\t/proc/sys\t/\ttmpfs\tx", "mount\t/proc/12abc\t/\ttmpfs\tx", "mount\t/proc/0\t/\ttmpfs\tx",
		"mount\t/proc/-1\t/\ttmpfs\tx", "mount\t/proc/99999999999999999999\t/\ttmpfs\tx", "mount\t/srv/proc/1\t/\ttmpfs\tx",
		"mount\t/proc/1", "hidden\t0\t0\tc\tn", "hidden\tx\t0\tc\tn", "hidden\t-4\t0\tc\tn", "hidden\t1", "#SKIP \x1b[2J", "junk", "#END",
	}, "\n")
	got, err := ParseHiddenProcesses([]byte(bad))
	if err != nil || len(got) != 0 {
		t.Errorf("got %v %+v", err, got)
	}
	got, _ = ParseHiddenProcesses([]byte("mount\t/proc/5\t/a\\012b\\999\\\ttmpfs\t\x1b\n#END\n"))
	if len(got) != 1 || got[0].Root != `/a b\999\` || got[0].Source != " " {
		t.Errorf("escapes: %+v", got)
	}
	var many strings.Builder
	for i := 1; i <= 1000; i++ {
		many.WriteString("hidden\t" + strconv.Itoa(i) + "\t0\tc\tn\n")
	}
	got, err = ParseHiddenProcesses([]byte(many.String() + "#END\n"))
	if len(got) != maxHiddenProcs || err == nil {
		t.Errorf("cap: %d %v", len(got), err)
	}
}

func TestParseHiddenProcessesIncomplete(t *testing.T) {
	for in, want := range map[string]string{
		"#SKIP nocgroup\n#END\n":  "no cgroup",
		"#SKIP tools\n#END\n":     "missing",
		"#SKIP mountinfo\n#END\n": "mountinfo",
		"#CAP candidates\n#END\n": "only some",
		"hidden\t2\t0\tc\tn\n":    "end marker",
	} {
		if _, err := ParseHiddenProcesses([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// hiddenOnly answers the hidden process script and nothing else.
type hiddenOnly struct{ localTransport }

func (hiddenOnly) Run(_ context.Context, c transport.Command) (transport.Result, error) {
	if c.ID() == "hidden-processes" {
		return transport.Result{Stdout: []byte("#SKIP nocgroup\n#END\n")}, nil
	}
	return transport.Result{ExitCode: 1}, nil
}

// A scan that could not compare must say so under the step's name.
func TestAllReportsHiddenProcessesAsIncomplete(t *testing.T) {
	_, errs := All(context.Background(), hiddenOnly{})
	for _, err := range errs {
		if strings.HasPrefix(err.Error(), "hidden_processes: ") {
			return
		}
	}
	t.Errorf("no hidden_processes error in %v", errs)
}

// Every scan without root or inside a container skips the comparison, so that
// must not mark the scan incomplete.
func TestParseHiddenProcessesUsualSkips(t *testing.T) {
	for _, in := range []string{"#SKIP root\n#END\n", "#SKIP pidns\n#END\n"} {
		if got, err := ParseHiddenProcesses([]byte(in)); err != nil || len(got) != 0 {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
}
