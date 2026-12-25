package collect

import (
	"path"
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// WithoutOwn leaves Driftkey's own processes and sockets out of the facts of
// a host it, or its collection script, ran on. Over SSH there are none.
//
// A copy of Driftkey that is being debugged, or has a library forced into
// it, stays: that may be someone tampering with the scan. So does a copy that
// another account runs, which can make it do anything, or that was another
// program when the processes were listed.
func WithoutOwn(f Facts, t transport.Transport) Facts {
	o, ok := t.(interface{ Own() transport.Own })
	if !ok {
		return f
	}
	own := o.Own()
	alone := slices.Clone(own.Alone)
	parent, started := map[int]int{}, map[int][]int{}
	exe := map[int]string{}
	for _, p := range f.Processes {
		parent[p.PID], exe[p.PID] = p.PPID, p.Exe
		started[p.PPID] = append(started[p.PPID], p.PID)
		if slices.Contains(own.Copies, p.PID) && slices.Contains(own.Users, p.UID) && p.Exe == own.Exe {
			alone = append(alone, p.PID)
		}
	}
	out := map[int]bool{}
	for next := slices.Clone(own.Tree); len(next) > 0; next = next[1:] {
		if pid := next[0]; !out[pid] {
			out[pid] = true
			next = append(next, started[pid]...)
		}
	}
	for _, pid := range alone {
		out[pid] = true
	}
	// The sudo it was started with, which can be two processes.
	for _, pid := range slices.Concat(alone, own.Tree) {
		for pid = parent[pid]; !out[pid] && startsAsRoot(exe[pid]); pid = parent[pid] {
			out[pid] = true
		}
	}
	for _, a := range f.ProcMem {
		if slices.Contains(alone, a.PID) {
			delete(out, a.PID)
		}
	}

	f.Processes = slices.DeleteFunc(slices.Clone(f.Processes), func(p Process) bool { return out[p.PID] })
	var socks []Socket
	for _, s := range f.Sockets {
		procs := slices.DeleteFunc(slices.Clone(s.Procs), func(p SocketProc) bool { return out[p.PID] })
		if len(procs) > 0 || len(s.Procs) == 0 {
			s.Procs = procs
			socks = append(socks, s)
		}
	}
	f.Sockets = socks
	return f
}

func startsAsRoot(exe string) bool {
	name := path.Base(exe)
	return strings.HasPrefix(exe, "/usr/") && (strings.HasPrefix(name, "sudo") || name == "doas")
}
