package collect

import (
	"os"
	"testing"
)

func TestParseProcesses(t *testing.T) {
	data, err := os.ReadFile("../../testdata/facts/ps_ubuntu.txt")
	if err != nil {
		t.Fatal(err)
	}
	procs, err := ParseProcesses(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != 6 {
		t.Fatalf("got %d processes, want 6", len(procs))
	}
	if p := procs[0]; p.PID != 1 || p.PPID != 0 || p.User != "root" || p.Args != "/sbin/init" {
		t.Errorf("first process = %+v", p)
	}
	if p := procs[2]; p.Args != "[kworker/0:0H-events_highpri]" {
		t.Errorf("kernel thread args = %q", p.Args)
	}
	if p := procs[5]; p.User != "www-data" || p.Args != "nginx: worker process" {
		t.Errorf("last process = %+v", p)
	}
}

func TestParseProcessesRejectsGarbage(t *testing.T) {
	if _, err := ParseProcesses([]byte("abc def ghi\n")); err == nil {
		t.Fatal("expected error for non-numeric pid")
	}
	if _, err := ParseProcesses([]byte("12 1\n")); err == nil {
		t.Fatal("expected error for short line")
	}
}
