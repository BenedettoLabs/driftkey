// Package collect gathers structured facts from a target.
//
// Everything a target prints is hostile input: parsers skip what they cannot
// read, never panic, cap sizes, and strip control characters from values.
package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Size caps for parsed data.
const (
	maxRecords   = 200_000 // per collector
	maxValueLen  = 4096    // characters kept from one value
	maxLineBytes = 1 << 20 // longer lines are cut before parsing
	maxNonce     = 100     // of a framing script; every line is compared with it
)

// Host identifies the target.
type Host struct {
	Hostname string `json:"hostname"`
	Kernel   string `json:"kernel"`
	Release  string `json:"release"`
	// Root says whether this scan could read what needs root.
	Root bool `json:"root,omitempty"`
}

// Facts is everything collected from one host.
type Facts struct {
	Host        Host          `json:"host"`
	CollectedAt time.Time     `json:"collected_at"`
	Processes   []Process     `json:"processes"`
	Sockets     []Socket      `json:"sockets"`
	Users       []User        `json:"users"`
	Cron        []CronEntry   `json:"cron"`
	Units       []Unit        `json:"units"`
	Keys        []AuthKey     `json:"keys"`
	Files       []WatchedFile `json:"files"`
	Modules     []Module      `json:"modules"`
	SUID        []SUIDFile    `json:"suid"`
	// ModuleView is where the kernel's lists of modules differ, and its taint
	// flags; nil when they could not be compared.
	ModuleView *ModuleView `json:"module_view,omitempty"`
	// ProcMem lists what is odd about processes' memory and environment.
	ProcMem []ProcAnomaly `json:"proc_memory,omitempty"`
	// HiddenProcs lists signs of processes kept out of the process list.
	HiddenProcs []HiddenProc `json:"hidden_processes,omitempty"`
	// Changed lists programs and libraries that differ from their package.
	Changed []ChangedProgram `json:"changed_programs,omitempty"`
	// Stray lists programs in the system's folders that no package installed.
	Stray []StrayProgram `json:"stray_programs,omitempty"`
	// Owners says which packages put files there; nil when not known.
	Owners *Owners `json:"owners,omitempty"`
	// Logins sums up the SSH server's log; nil in scans made before
	// Driftkey read it.
	Logins *LoginLog `json:"logins,omitempty"`
	// PacketSocks lists who holds packet and raw sockets, which see traffic
	// meant for other programs.
	PacketSocks []PacketSocket `json:"packet_sockets,omitempty"`
	// Tracks lists places where logging was turned off, and the state of
	// the logging services.
	Tracks []Track `json:"tracks,omitempty"`
	// Kube is set on a Kubernetes node.
	Kube *Kube `json:"kubernetes,omitempty"`
	// Immutable lists files locked with chattr in the places an intruder uses
	// to stay.
	Immutable []ImmutableFile `json:"immutable,omitempty"`
	// Windows is set on a Windows host, where the lists above are empty.
	Windows *Windows `json:"windows,omitempty"`
}

// Options turns off the collectors that take the most time and work on a big
// host. A skipped collector is reported in the returned errors, so a scan
// that skipped one is never taken as proof that something is gone.
type Options struct {
	SkipProcessMemory bool
	SkipSUID          bool
	SkipPackages      bool
}

var errSkipped = errors.New("skipped by your settings")

// All runs every collector against t. A collector that fails is recorded in
// the returned errors and the others still run.
func All(ctx context.Context, t transport.Transport) (Facts, []error) {
	return AllWith(ctx, t, Options{})
}

// AllWith is All with some collectors turned off.
func AllWith(ctx context.Context, t transport.Transport, o Options) (Facts, []error) {
	if w, ok := t.(windowsHost); ok && t.OS().Kernel == transport.WindowsKernel {
		return allWindows(ctx, w, t.OS())
	}
	f := Facts{CollectedAt: time.Now().UTC()}
	var errs []error
	record := func(name string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	// Each step is skipped, with the context's error recorded, once ctx ends.
	step := func(name string, fn func() error) {
		if err := ctx.Err(); err != nil {
			record(name, err)
			return
		}
		record(name, fn())
	}

	var kubeFiles []WatchedFile
	info := t.OS()
	f.Host = Host{Hostname: info.Hostname, Kernel: info.Kernel, Root: info.Root}
	step("host", func() error {
		out, err := runOK(ctx, t, transport.KernelRelease())
		f.Host.Release = clean(strings.TrimSpace(string(out)))
		return err
	})
	// Users first: the process list resolves uids with it.
	step("users", func() (err error) { f.Users, err = Users(ctx, t); return })
	step("processes", func() (err error) { f.Processes, err = Processes(ctx, t, f.Users); return })
	// Right after the processes, before short-lived containers are gone.
	step("kubernetes", func() error {
		k, files, err := Kubernetes(ctx, t, info.Hostname)
		f.Kube = k
		labelProcesses(f.Processes, k)
		kubeFiles = files
		return err
	})
	step("hidden_processes", func() (err error) { f.HiddenProcs, err = HiddenProcesses(ctx, t); return })
	step("sockets", func() (err error) { f.Sockets, err = Sockets(ctx, t); return })
	step("packet_sockets", func() (err error) { f.PacketSocks, err = PacketSockets(ctx, t); return })
	step("cron", func() (err error) { f.Cron, err = Cron(ctx, t); return })
	step("systemd", func() (err error) { f.Units, err = Units(ctx, t); return })
	step("authorized_keys", func() (err error) { f.Keys, err = AuthorizedKeys(ctx, t); return })
	step("files", func() (err error) { f.Files, err = WatchedFiles(ctx, t); return })
	step("autorun", func() error { files, err := AutorunFiles(ctx, t); f.Files = append(f.Files, files...); return err })
	f.Files = append(f.Files, kubeFiles...)
	step("logins", func() (err error) { f.Logins, err = SSHLogins(ctx, t); return })
	step("tracks", func() (err error) { f.Tracks, err = Tracks(ctx, t); return })
	step("immutable", func() (err error) { f.Immutable, err = ImmutableFiles(ctx, t); return })
	step("modules", func() (err error) { f.Modules, err = Modules(ctx, t); return })
	step("module_view", func() (err error) { f.ModuleView, err = CompareModules(ctx, t); return })
	step("process_memory", func() (err error) {
		if o.SkipProcessMemory {
			return errSkipped
		}
		f.ProcMem, err = ProcessMemory(ctx, t)
		return
	})
	step("packages", func() (err error) {
		if o.SkipPackages {
			return errSkipped
		}
		f.Changed, err = ChangedPrograms(ctx, t)
		return
	})
	step("stray_programs", func() (err error) {
		if o.SkipPackages {
			return errSkipped
		}
		f.Stray, err = StrayPrograms(ctx, t)
		return
	})
	// Late: searching the file systems is the slowest step on a big disk, and
	// must not use up the time the checks before it need.
	step("suid", func() (err error) {
		if o.SkipSUID {
			return errSkipped
		}
		f.SUID, err = SUID(ctx, t)
		return
	})
	// This only sorts alerts, so it may go without when time is short.
	step("owners", func() (err error) {
		if o.SkipPackages {
			return errSkipped
		}
		f.Owners, err = FileOwners(ctx, t)
		return
	})
	return f, errs
}

// errTruncated reports that a command's output hit the size limit. The
// output returned with it is still valid up to that point.
var errTruncated = errors.New("output truncated at the size limit")

// errTooMany reports that a list was cut at maxRecords.
var errTooMany = errors.New("too many entries, the rest are not listed")

// runOK runs a command and returns stdout. A non-zero exit is an error. A
// truncated result returns both its (partial) stdout and errTruncated.
func runOK(ctx context.Context, t transport.Transport, cmd transport.Command) ([]byte, error) {
	r, err := t.Run(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if r.ExitCode != 0 {
		msg := strings.TrimSpace(string(r.Stderr))
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		return nil, fmt.Errorf("%s exited %d: %s", cmd.ID(), r.ExitCode, clean(msg))
	}
	if r.Truncated {
		return r.Stdout, errTruncated
	}
	return r.Stdout, nil
}

// clean makes a target-supplied value safe to store and print: valid UTF-8,
// no control characters or marks that reorder text on screen, bounded length.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxValueLen {
		s = string(r[:maxValueLen])
	}
	return s
}

// eachLine calls fn for every line of data (without the newline), cutting
// overlong lines, and returns how many it cut. fn returns false to stop.
func eachLine(data []byte, fn func(line string) bool) (cut int) {
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		if len(line) > maxLineBytes {
			line = line[:maxLineBytes]
			cut++
		}
		if !fn(strings.TrimSuffix(string(line), "\r")) {
			return cut
		}
	}
	return cut
}

// section is one file's worth of lines from a framed script output.
type section struct {
	Name  string
	Lines []string
	// Cut says lines are missing: the file, or all files together, went over
	// a size limit.
	Cut bool
}

// parseSections splits the output of a framing script (see transport's
// scripts): a "DKMARK <nonce>" first line, then "<nonce> FILE <name>"
// headers each followed by that file's lines, and "<nonce> CUT" after a file
// that was cut (its last, partial line is dropped). Only headers that carry the
// nonce count, so file content cannot forge one. Names are returned raw
// (the keys script puts a tab in them); callers clean what they keep.
func parseSections(out []byte) []section {
	var (
		nonce    string
		sections []section
		total    int
	)
	eachLine(out, func(line string) bool {
		if nonce == "" {
			if rest, ok := strings.CutPrefix(line, "DKMARK "); ok && rest != "" && len(rest) <= maxNonce {
				nonce = rest
			}
			return true
		}
		if name, ok := strings.CutPrefix(line, nonce+" FILE "); ok {
			if len(sections) >= maxRecords {
				sections[len(sections)-1].Cut = true
				return false
			}
			sections = append(sections, section{Name: name})
			return true
		}
		if len(sections) > 0 && line == nonce+" CUT" {
			s := &sections[len(sections)-1]
			s.Cut = true
			if n := len(s.Lines); n > 0 {
				s.Lines = s.Lines[:n-1]
			}
			return true
		}
		if len(sections) > 0 {
			if total++; total > 4*maxRecords {
				sections[len(sections)-1].Cut = true
				return false
			}
			s := &sections[len(sections)-1]
			s.Lines = append(s.Lines, line)
		}
		return true
	})
	return sections
}
