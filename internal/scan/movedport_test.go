package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// A service that gets a new random local port on every start is reported
// once; a second port beside it still is.
func TestMovedPortIsNotNew(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	scan := func(ports ...int) []string {
		f := cleanFacts()
		f.Processes = append(f.Processes, collect.Process{PID: 20, Exe: "/usr/bin/containerd", Comm: "containerd"})
		for _, p := range ports {
			f.Sockets = append(f.Sockets, collect.Socket{Proto: "tcp", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: p,
				Procs: []collect.SocketProc{{Name: "containerd", PID: 20}}})
		}
		res, err := Process(ctx, st, Meta{Target: "web", User: "root", Addr: "1.2.3.4:22", StartedAt: time.Now()}, f, nil)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, fd := range res.Findings {
			if fd.CheckID == "N1" {
				got = append(got, fd.Evidence["port"])
			}
		}
		return got
	}
	scan(40001)
	if _, err := AcceptLatest(ctx, st, "web"); err != nil {
		t.Fatal(err)
	}
	for i, p := range []int{41002, 42003} {
		if got := scan(p); len(got) != 0 {
			t.Errorf("restart %d: reported %v", i+1, got)
		}
	}
	if got := scan(42003, 43004); len(got) != 1 || got[0] != "43004" {
		t.Errorf("second port: reported %v", got)
	}
	// With one port gone and two new, either may be somebody else's.
	st2 := openStore(t)
	st = st2
	scan(40001)
	if _, err := AcceptLatest(ctx, st, "web"); err != nil {
		t.Fatal(err)
	}
	if got := scan(41002, 41003); len(got) != 2 {
		t.Errorf("one moved, one new, and nothing says which: reported %v", got)
	}
}

// A scan that did not get to see every socket cannot say that a port is gone.
func TestMovedPortOnPartialScan(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	scan := func(errs []error, port int) int {
		f := cleanFacts()
		f.Processes = append(f.Processes, collect.Process{PID: 20, Exe: "/usr/bin/containerd", Comm: "containerd"})
		f.Sockets = append(f.Sockets, collect.Socket{Proto: "tcp", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: port,
			Procs: []collect.SocketProc{{Name: "containerd", PID: 20}}})
		res, err := Process(ctx, st, Meta{Target: "web", StartedAt: time.Now()}, f, errs)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, fd := range res.Findings {
			if fd.CheckID == "N1" {
				n++
			}
		}
		return n
	}
	scan(nil, 40001)
	if _, err := AcceptLatest(ctx, st, "web"); err != nil {
		t.Fatal(err)
	}
	if n := scan([]error{errors.New("sockets: output truncated at the size limit")}, 41002); n != 1 {
		t.Errorf("%d new ports reported, want 1", n)
	}
	// Not knowing the packages hides nothing, so the scan still counts as whole.
	scan([]error{errors.New("owners: timed out")}, 41002)
	h, err := st.HostByTarget(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	if SeenInLatest(ctx, st, h.ID) == nil {
		t.Error("without the packages, the scan counts as unfinished")
	}
}
