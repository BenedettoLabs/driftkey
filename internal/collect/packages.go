package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// ChangedProgram is an installed program or library whose content is not what
// its package put there, by the host's own package database.
type ChangedProgram struct {
	Path string `json:"path"`
	// Real is the file behind Path when Path is a link.
	Real    string `json:"real,omitempty"`
	Package string `json:"package,omitempty"`
	// MovedTo is set when dpkg was told by hand to keep the package's own
	// file there, so that Path is someone's replacement.
	MovedTo  string    `json:"moved_to,omitempty"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified,omitzero"`
	// Changed is the inode change time, which touch cannot set back.
	Changed time.Time `json:"changed,omitzero"`
	UID     int       `json:"uid"` // -1 when unknown
	Mode    string    `json:"mode,omitempty"`
	SHA256  string    `json:"sha256,omitempty"`
	// Kind is "elf", "script", "other", "odd" for something that is no
	// regular file, or "big" for one too large to compare. Those two were not
	// read.
	Kind string `json:"kind"`
	// Set, on the first entry when not all could be listed, stands for the
	// paths of all that differ.
	Set string `json:"set,omitempty"`
}

const maxChangedPrograms = 600

// ChangedPrograms compares installed programs with their packages.
func ChangedPrograms(ctx context.Context, t transport.Transport) ([]ChangedProgram, error) {
	out, err := runOK(ctx, t, transport.ChangedPrograms())
	if out == nil {
		return nil, err
	}
	list, perr := ParseChangedPrograms(out)
	return list, errors.Join(err, perr)
}

// packageNotes are the script's reasons for an incomplete comparison. A host
// without a package database Driftkey can read ("nodb") is not one of them:
// that holds for every scan of it.
var packageNotes = map[string]string{
	"#SKIP tools":   "programs were not compared with their packages: a needed tool is missing on the host",
	"#SKIP format":  "programs were not compared with their packages: the package database could not be read",
	"#CAP busy":     "some programs written in the last minutes differ from their packages, but packages were being installed; scan again when that is done",
	"#CAP unread":   "some programs could not be read and were not compared with their packages",
	"#CAP time":     "not every program was compared with its package in the time allowed",
	"#CAP changed":  "too many programs differ from their packages; only the first are listed",
	"no end marker": "comparing programs with their packages did not finish",
}

// ParseChangedPrograms parses the output of the package script. Lines that do
// not fit are skipped.
func ParseChangedPrograms(out []byte) ([]ChangedProgram, error) {
	var (
		list  []ChangedProgram
		errs  []error
		seen  = map[string]bool{}
		ended bool
	)
	note := func(key string) {
		if msg := packageNotes[key]; msg != "" && !seen[key] {
			seen[key] = true
			errs = append(errs, errors.New(msg))
		}
	}
	paths, set := map[string]bool{}, ""
	eachLine(out, func(line string) bool {
		if line == "#END" {
			ended = true
			return false
		}
		if f := strings.Fields(line); len(f) == 3 && f[0] == "#SET" && isHex(f[2], 64) {
			set = f[2]
			return true
		}
		if strings.HasPrefix(line, "#") {
			note(line)
			return true
		}
		p, ok := parseChangedProgram(strings.Split(line, "\t"))
		if !ok || paths[p.Path] {
			return true
		}
		if len(list) >= maxChangedPrograms {
			note("#CAP changed")
			return false
		}
		paths[p.Path] = true
		list = append(list, p)
		return true
	})
	if !ended && !seen["#CAP changed"] {
		note("no end marker")
	}
	if seen["#CAP changed"] && len(list) > 0 {
		list[0].Set = set
	}
	return list, errors.Join(errs...)
}

func parseChangedProgram(f []string) (ChangedProgram, bool) {
	if len(f) != 12 || f[0] != "changed" || !strings.HasPrefix(f[1], "/") {
		return ChangedProgram{}, false
	}
	p := ChangedProgram{
		Path: clean(f[1]), Package: clean(f[3]), MovedTo: clean(f[4]),
		Modified: unixTime(f[6]), Changed: unixTime(f[7]), UID: -1, Kind: "other",
	}
	if f[2] != f[1] {
		p.Real = clean(f[2])
	}
	p.Size, _ = strconv.ParseInt(f[5], 10, 64)
	if uid, err := strconv.Atoi(f[8]); err == nil && uid >= 0 {
		p.UID = uid
	}
	if m, err := strconv.ParseUint(f[9], 8, 16); err == nil {
		p.Mode = strconv.FormatUint(m, 8)
	}
	if isHex(f[10], 64) {
		p.SHA256 = f[10]
	}
	if f[11] == "elf" || f[11] == "script" || f[11] == "odd" || f[11] == "big" {
		p.Kind = f[11]
	}
	return p, true
}

// unixTime reads seconds since 1970, or gives the zero time.
func unixTime(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 1<<36 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}
