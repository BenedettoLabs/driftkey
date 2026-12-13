// Package collect gathers structured facts from a target.
package collect

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Process is one running process.
type Process struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	User string `json:"user"`
	Args string `json:"args"`
}

// Processes lists running processes on the target.
func Processes(ctx context.Context, t transport.Transport) ([]Process, error) {
	r, err := t.Run(ctx, transport.ProcessList())
	if err != nil {
		return nil, err
	}
	if r.ExitCode != 0 {
		return nil, fmt.Errorf("ps exited %d: %s", r.ExitCode, strings.TrimSpace(string(r.Stderr)))
	}
	return ParseProcesses(r.Stdout)
}

// ParseProcesses parses `ps -eo pid=,ppid=,user:32=,args=` output.
// Only args may contain spaces, so it comes last. Process names (comm) can
// contain spaces too, so they are collected from /proc in a later collector.
func ParseProcesses(out []byte) ([]Process, error) {
	var procs []Process
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			return nil, fmt.Errorf("ps line %d: want at least 3 fields, got %q", n, line)
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			return nil, fmt.Errorf("ps line %d: bad pid %q", n, f[0])
		}
		ppid, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, fmt.Errorf("ps line %d: bad ppid %q", n, f[1])
		}
		p := Process{PID: pid, PPID: ppid, User: f[2]}
		if len(f) > 3 {
			p.Args = strings.Join(f[3:], " ")
		}
		procs = append(procs, p)
	}
	return procs, sc.Err()
}
