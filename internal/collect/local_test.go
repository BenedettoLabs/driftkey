package collect

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// localTransport runs commands on this machine, the way the SSH server in the
// transport tests does, so the real scripts meet a real /proc.
type localTransport struct{}

func (localTransport) Run(ctx context.Context, c transport.Command) (transport.Result, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", "LC_ALL=C "+c.String())
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := transport.Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if ee, ok := err.(*exec.ExitError); ok {
		res.ExitCode = ee.ExitCode()
		err = nil
	}
	return res, err
}
func (localTransport) OS() transport.OSInfo {
	return transport.OSInfo{Kernel: "Linux", Hostname: "local"}
}
func (localTransport) Close() error { return nil }

// The collectors' scripts must run under a real sh and their output must
// parse. Failures that depend on the machine (no ss, no permission) are
// tolerated; panics and unparseable output are not.
func TestAllAgainstThisMachine(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("collectors target Linux")
	}
	f, errs := All(context.Background(), localTransport{})
	t.Logf("collector errors on this machine: %v", errs)
	if len(f.Users) == 0 {
		t.Error("no users parsed from /etc/passwd")
	}
	if len(f.Processes) == 0 {
		t.Fatal("no processes parsed from /proc")
	}
	self := os.Getpid()
	found := false
	for _, p := range f.Processes {
		if p.PID == self {
			found = true
			if p.PPID != os.Getppid() || p.Comm == "" || p.User == "" || p.Cmdline == "" {
				t.Errorf("own process record = %+v", p)
			}
		}
	}
	if !found {
		t.Errorf("own pid %d missing from %d processes", self, len(f.Processes))
	}
	for _, e := range errs {
		if bytes.Contains([]byte(e.Error()), []byte("processes:")) || bytes.Contains([]byte(e.Error()), []byte("users:")) {
			t.Errorf("unexpected error: %v", e)
		}
	}
}
