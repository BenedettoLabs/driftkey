package collect

import (
	"slices"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

type ownTransport struct {
	localTransport
	own transport.Own
}

func (o ownTransport) Own() transport.Own { return o.own }

func TestWithoutOwn(t *testing.T) {
	f := Facts{
		Processes: []Process{
			{PID: 1, Exe: "/sbin/init"},
			{PID: 10, PPID: 1, Exe: "/bin/bash"},
			{PID: 20, PPID: 10, Exe: "/usr/bin/sudo"},
			{PID: 21, PPID: 20, Exe: "/usr/bin/sudo"},
			{PID: 30, PPID: 21, Exe: "/root/.local/bin/driftkey"},
			{PID: 31, PPID: 30, Exe: "/usr/bin/firefox"}, // the dashboard opened it
			{PID: 42, PPID: 41, Exe: "/usr/bin/awk"},     // listed before its parent
			{PID: 41, PPID: 40, Exe: "/bin/sh"},
			{PID: 40, PPID: 30, Exe: "/usr/bin/sudo"},
			{PID: 50, PPID: 1, Exe: "/tmp/driftkey"},
			{PID: 60, PPID: 1, Exe: "/home/a/driftkey"},
			{PID: 70, PPID: 71, Exe: "/bin/a"}, // parents in a circle
			{PID: 71, PPID: 70, Exe: "/bin/b"},
		},
		ProcMem: []ProcAnomaly{{PID: 60}},
		Sockets: []Socket{
			{LocalPort: 1, Procs: []SocketProc{{PID: 30}}},
			{LocalPort: 2, Procs: []SocketProc{{PID: 30}, {PID: 50}}},
			{LocalPort: 3},
		},
	}
	pids := func(f Facts) (out []int) {
		for _, p := range f.Processes {
			out = append(out, p.PID)
		}
		return out
	}
	got := WithoutOwn(f, ownTransport{own: transport.Own{Alone: []int{30, 60}, Tree: []int{40}}})
	// 50 only has the name; 60 is Driftkey, but something is wrong with it.
	if want := []int{1, 10, 31, 50, 60, 70, 71}; !slices.Equal(pids(got), want) {
		t.Errorf("left %v, want %v", pids(got), want)
	}
	if len(got.Sockets) != 2 || got.Sockets[0].LocalPort != 2 || len(got.Sockets[0].Procs) != 1 || got.Sockets[1].LocalPort != 3 {
		t.Errorf("sockets = %+v", got.Sockets)
	}
	if len(f.Processes) != 13 || len(f.Sockets[1].Procs) != 2 {
		t.Error("the facts passed in were changed")
	}
	if got := WithoutOwn(f, localTransport{}); len(got.Processes) != 13 {
		t.Error("processes were left out of a scan over SSH")
	}
	loop := ownTransport{own: transport.Own{Tree: []int{70}}}
	if got := WithoutOwn(f, loop); len(got.Processes) != 11 {
		t.Errorf("circle: %v", pids(got))
	}
}

// An account on the host can run Driftkey's program too, change what it does
// in memory, or start it in the place of its own program once the processes
// were listed. Its copies stay in the facts.
func TestWithoutOwnCopies(t *testing.T) {
	const exe = "/usr/local/bin/driftkey"
	f := Facts{
		Processes: []Process{
			{PID: 30, UID: 0, Exe: exe},
			{PID: 40, UID: 0, Exe: exe},         // root's dashboard
			{PID: 41, UID: 1000, Exe: exe},      // the dashboard of who may change the program
			{PID: 50, UID: 1001, Exe: exe},      // another account's
			{PID: 51, UID: 0, Exe: "/tmp/a"},    // was another program when listed
			{PID: 52, UID: 0, Exe: exe},         // debugged
			{PID: 60, PPID: 50, Exe: "/bin/sh"}, // started by a copy
		},
		ProcMem: []ProcAnomaly{{PID: 52}},
		Sockets: []Socket{{LocalPort: 1, Procs: []SocketProc{{PID: 40}}}, {LocalPort: 2, Procs: []SocketProc{{PID: 50}}}, {LocalPort: 3, Procs: []SocketProc{{PID: 51}}}},
	}
	own := transport.Own{Alone: []int{30}, Copies: []int{40, 41, 50, 51, 52, 99}, Exe: exe, Users: []int{0, 1000}}
	got := WithoutOwn(f, ownTransport{own: own})
	var pids, ports []int
	for _, p := range got.Processes {
		pids = append(pids, p.PID)
	}
	for _, s := range got.Sockets {
		ports = append(ports, s.LocalPort)
	}
	if want := []int{50, 51, 52, 60}; !slices.Equal(pids, want) {
		t.Errorf("left %v, want %v", pids, want)
	}
	if want := []int{2, 3}; !slices.Equal(ports, want) {
		t.Errorf("left ports %v, want %v", ports, want)
	}
}
