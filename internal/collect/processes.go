package collect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Process is one running process, read from /proc.
type Process struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	UID  int    `json:"uid"`
	User string `json:"user"`
	Comm string `json:"comm"`
	// Exe is the executable path. It ends with " (deleted)" when the file was
	// removed after the process started, and is empty for kernel threads or
	// when the collector lacked permission.
	Exe string `json:"exe"`
	Cwd string `json:"cwd"`
	// FD0, FD1 and FD2 are the targets of stdin, stdout and stderr, such as
	// "/dev/null", "pipe:[1234]" or "socket:[5678]".
	FD0     string `json:"fd0"`
	FD1     string `json:"fd1"`
	FD2     string `json:"fd2"`
	Cmdline string `json:"cmdline"`
	// Args are the arguments of Cmdline one by one, only when its spaces do
	// not tell them apart: one has a space in it, or is empty.
	Args []string `json:"args,omitempty"`
	// Replaced says a deleted program's path holds a file again.
	Replaced bool `json:"replaced,omitempty"`
	// In is the container it runs in, nil for none.
	In *InContainer `json:"in,omitempty"`
}

// Processes lists running processes, resolving owners with users.
func Processes(ctx context.Context, t transport.Transport, users []User) ([]Process, error) {
	out, err := runOK(ctx, t, transport.Processes())
	if out == nil {
		return nil, err
	}
	procs, perr := ParseProcesses(out)
	ResolveUsers(procs, users)
	return procs, errors.Join(err, perr)
}

// ParseProcesses parses the output of the process script: one line per
// process with ten tab-separated fields (pid, ppid, uid, comm, exe, cwd,
// fd0, fd1, fd2, cmdline) and sometimes an eleventh, "replaced", then "#END".
// "#INET" lines before the end name sockets that are network sockets even
// though a row calls them "unix", and "#BOX" lines name the container of the
// process above. Lines that do not fit are skipped. The
// result is returned with an error when rows were skipped, when that lookup
// did not finish, or when the end marker is missing.
func ParseProcesses(out []byte) ([]Process, error) {
	var (
		procs   []Process
		ended   bool
		skipped int
		checked bool
		inet    = map[string]bool{}
	)
	cut := eachLine(out, func(line string) bool {
		switch {
		case line == "":
			return true
		case line == "#END":
			ended = true
			return false
		case line == "#INETOK":
			checked = true
			return true
		case strings.HasPrefix(line, "#INET "):
			inet[strings.TrimPrefix(line, "#INET ")] = true
			return true
		case strings.HasPrefix(line, "#BOX\t"):
			if pid, in := parseBox(line); in != nil && len(procs) > 0 && procs[len(procs)-1].PID == pid {
				procs[len(procs)-1].In = in
			}
			return true
		case len(procs) >= maxRecords:
			return false
		}
		f := strings.Split(line, "\t")
		replaced := len(f) == 11 && f[10] == "replaced"
		if len(f) != 10 && !replaced {
			skipped++
			return true
		}
		pid, e1 := strconv.Atoi(f[0])
		ppid, e2 := strconv.Atoi(f[1])
		uid, e3 := strconv.Atoi(f[2])
		if e1 != nil || e2 != nil || e3 != nil || pid <= 0 || ppid < 0 || uid < 0 {
			skipped++
			return true
		}
		procs = append(procs, Process{
			PID: pid, PPID: ppid, UID: uid,
			Comm: clean(f[3]), Exe: clean(f[4]), Cwd: clean(f[5]),
			FD0: clean(f[6]), FD1: clean(f[7]), FD2: clean(f[8]),
			Cmdline: strings.TrimSpace(clean(f[9])), Args: splitArgs(f[9]), Replaced: replaced,
		})
		return true
	})
	local := false
	for i := range procs {
		for _, fd := range []*string{&procs[i].FD0, &procs[i].FD1, &procs[i].FD2} {
			rest, ok := strings.CutPrefix(*fd, "unix:[")
			if !ok {
				continue
			}
			local = true
			if inet[strings.TrimSuffix(rest, "]")] {
				*fd = "socket:[" + rest
			}
		}
	}
	var errs []error
	if !ended {
		errs = append(errs, errors.New("process list incomplete: end marker missing"))
	} else if local && !checked {
		errs = append(errs, errors.New("could not check which sockets are network connections"))
	}
	if skipped+cut > 0 {
		errs = append(errs, fmt.Errorf("process list incomplete: %d rows could not be read", skipped+cut))
	}
	return procs, errors.Join(errs...)
}

// splitArgs reads a command line whose arguments each end with the byte 0x1f,
// nil when spaces tell them apart just as well.
func splitArgs(s string) []string {
	if !strings.Contains(s, "\x1f") {
		return nil // from a version that did not mark them
	}
	args := strings.Split(strings.TrimRight(s, "\x1f"), "\x1f")
	for i := range args {
		args[i] = clean(args[i])
	}
	if slices.Equal(args, strings.Fields(strings.Join(args, " "))) {
		return nil
	}
	return args
}

// ResolveUsers fills in Process.User from the uid. Unknown uids show as the number.
func ResolveUsers(procs []Process, users []User) {
	names := make(map[int]string, len(users))
	for _, u := range users {
		if _, ok := names[u.UID]; !ok {
			names[u.UID] = u.Name
		}
	}
	for i := range procs {
		if n, ok := names[procs[i].UID]; ok {
			procs[i].User = n
		} else {
			procs[i].User = strconv.Itoa(procs[i].UID)
		}
	}
}
