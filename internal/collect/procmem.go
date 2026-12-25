package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// ProcAnomaly is one odd thing about a running process's memory or
// environment.
type ProcAnomaly struct {
	PID int `json:"pid"`
	// Kind is "traced" (a debugger is attached), "library" (an executable
	// file mapped from an odd place), "preload" (LD_PRELOAD or LD_AUDIT set
	// in the process's own environment) or "code" (executable memory with no
	// file behind it).
	Kind string `json:"kind"`
	// Flags is the tracer's pid for "traced", a comma-separated list of
	// memfd, temp, hidden and deleted for "library", the variable name
	// for "preload", and rwx or rx, hollow and engine for "code".
	Flags string `json:"flags"`
	// Value is the tracer's name, the library's path, the preload value or
	// the size in kB.
	Value string `json:"value"`
}

// ProcessMemory collects what is odd about the processes' memory and
// environment.
func ProcessMemory(ctx context.Context, t transport.Transport) ([]ProcAnomaly, error) {
	out, err := runOK(ctx, t, transport.ProcessMemory())
	if out == nil {
		return nil, err
	}
	list, perr := ParseProcessMemory(out)
	return list, errors.Join(err, perr)
}

// ParseProcessMemory parses the output of the process memory script. Lines
// that do not fit are skipped. The result is returned with an error when the
// end marker is missing or the host has no awk.
func ParseProcessMemory(out []byte) ([]ProcAnomaly, error) {
	var (
		list  []ProcAnomaly
		ended bool
		noAwk bool
	)
	eachLine(out, func(line string) bool {
		switch {
		case line == "":
			return true
		case line == "#END":
			ended = true
			return false
		case line == "#NOAWK":
			noAwk = true
			return true
		case len(list) >= maxRecords:
			return false
		}
		f := strings.SplitN(line, "\t", 4)
		if len(f) != 4 {
			return true
		}
		pid, err := strconv.Atoi(f[1])
		if err != nil || pid <= 0 {
			return true
		}
		a := ProcAnomaly{PID: pid, Kind: f[0], Flags: clean(f[2]), Value: clean(f[3])}
		switch a.Kind {
		case "traced":
			if n, err := strconv.Atoi(a.Flags); err != nil || n <= 0 {
				return true
			}
		case "code":
			if n, err := strconv.ParseInt(a.Value, 10, 64); err != nil || n <= 0 {
				return true
			}
		case "library", "preload":
		default:
			return true
		}
		list = append(list, a)
		return true
	})
	var errs []error
	if !ended {
		errs = append(errs, errors.New("process memory list incomplete: end marker missing"))
	}
	if noAwk {
		errs = append(errs, errors.New("process libraries not checked: awk is missing on the host"))
	}
	return list, errors.Join(errs...)
}
