package transport

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLocalOnlyOnLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux can")
	}
	if _, err := OpenLocal(context.Background(), "auto"); !errors.Is(err, ErrNotLinux) {
		t.Errorf("err = %v", err)
	}
}

func openLocal(t *testing.T) *localTransport {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("scans Linux")
	}
	tr, err := OpenLocal(context.Background(), "never")
	if err != nil {
		t.Fatal(err)
	}
	return tr.(*localTransport)
}

func TestLocalRun(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // nothing is taken from the caller's PATH
	t.Setenv("DRIFTKEY_SECRET", "x")
	l := openLocal(t)
	if l.OS().Kernel != "Linux" || l.OS().Root != (os.Geteuid() == 0) {
		t.Errorf("os = %+v", l.OS())
	}
	ctx := context.Background()
	r, err := l.sendLocal(ctx, "t", []string{"sh", "-c", "cat; env; echo no >&2; exit 7"}, "in\n")
	if err != nil || r.ExitCode != 7 || !strings.HasPrefix(string(r.Stdout), "in\n") || string(r.Stderr) != "no\n" {
		t.Errorf("%+v, %v", r, err)
	}
	if env := string(r.Stdout); strings.Contains(env, "SECRET") || !strings.Contains(env, "PATH="+localPath+"\n") || !strings.Contains(env, "LC_ALL=C\n") {
		t.Errorf("environment: %s", env)
	}
	if r, err := l.sendLocal(ctx, "t", []string{"sh", "-c", "kill -9 $$"}, ""); err != nil || r.ExitCode != 137 {
		t.Errorf("killed: %+v, %v", r, err)
	}
	if r, err := l.sendLocal(ctx, "t", []string{"no-such-program"}, ""); err != nil || r.ExitCode != 127 {
		t.Errorf("missing: %+v, %v", r, err)
	}
	if r, err := l.sendLocal(ctx, "t", []string{"head", "-c", "17000000", "/dev/zero"}, ""); err != nil || len(r.Stdout) != MaxOutput || !r.Truncated {
		t.Errorf("long output: %d bytes, cut %v, %v", len(r.Stdout), r.Truncated, err)
	}
}

// Stopping a scan stops what its scripts started.
func TestLocalStop(t *testing.T) {
	l := openLocal(t)
	file := t.TempDir() + "/late"
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	_, err := l.sendLocal(ctx, "t", []string{"sh", "-c", "(sleep 2; touch " + file + ") & wait"}, "")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 1500*time.Millisecond {
		t.Errorf("err = %v after %s", err, time.Since(began))
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(file); err == nil {
		t.Error("a child outlived the stopped scan")
	}
}

func TestLocalOwn(t *testing.T) {
	l := openLocal(t)
	if _, err := l.Run(context.Background(), Processes()); err != nil {
		t.Fatal(err)
	}
	own := l.Own()
	if !slices.Contains(own.Alone, os.Getpid()) || len(own.Tree) != 1 || own.Tree[0] < 2 {
		t.Errorf("own = %+v", own)
	}
}
