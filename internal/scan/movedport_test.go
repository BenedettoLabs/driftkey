package scan

import (
	"context"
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
	// One port gone explains one new port, not two.
	st2 := openStore(t)
	st = st2
	scan(40001)
	if _, err := AcceptLatest(ctx, st, "web"); err != nil {
		t.Fatal(err)
	}
	if got := scan(41002, 41003); len(got) != 1 {
		t.Errorf("one moved, one new: reported %v", got)
	}
}
