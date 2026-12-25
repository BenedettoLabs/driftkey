package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// StrayProgram is a program or PAM module in one of the system's own folders
// that no package installed.
type StrayProgram struct {
	Path string `json:"path"`
	// Real is where the path ends when it is a link.
	Real string `json:"real,omitempty"`
	// Taken marks a name that a package did install as a link, but that now
	// ends at a file no package installed or, without Real, is a file itself.
	Taken    bool      `json:"taken,omitempty"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Changed  time.Time `json:"changed"`
	UID      int       `json:"uid"` // -1 when unknown
	Mode     string    `json:"mode,omitempty"`
	SHA256   string    `json:"sha256,omitempty"`
	Kind     string    `json:"kind"` // "elf", "script", "other", "big" when over 2 GB, "folder", or "odd" for pipes and the like
	// Set, on the first entry when not all could be listed, stands for the
	// names of all.
	Set string `json:"set,omitempty"`
}

// StrayPrograms lists programs in the system's folders that no package
// installed.
func StrayPrograms(ctx context.Context, t transport.Transport) ([]StrayProgram, error) {
	out, err := runOK(ctx, t, transport.StrayPrograms())
	if out == nil {
		return nil, err
	}
	list, perr := ParseStrayPrograms(out)
	return list, errors.Join(err, perr)
}

// strayNotes are the script's reasons for an incomplete list.
var strayNotes = map[string]string{
	"#SKIP tools":   "programs no package installed were not looked for: a needed tool is missing on the host",
	"#SKIP format":  "programs no package installed were not looked for: the package database could not be read",
	"#CAP busy":     "some new programs belong to no package, but packages were being installed; scan again when that is done",
	"#CAP changed":  "too many programs belong to no package; only the first are listed",
	"no end marker": "looking for programs no package installed did not finish",
}

// ParseStrayPrograms parses the output of the script. Lines that do not fit
// are skipped.
func ParseStrayPrograms(out []byte) ([]StrayProgram, error) {
	var list []StrayProgram
	paths := map[string]bool{}
	set, ended, errs := packageLines(out, strayNotes, func(f []string) bool {
		p, ok := parseStrayProgram(f)
		if !ok || paths[p.Path] {
			return true
		}
		if len(list) >= maxChangedPrograms {
			return false
		}
		paths[p.Path] = true
		list = append(list, p)
		return true
	})
	if !ended {
		errs = append(errs, errors.New(strayNotes["no end marker"]))
	}
	if set != "" && len(list) > 0 {
		list[0].Set = set
	}
	return list, errors.Join(errs...)
}

func parseStrayProgram(f []string) (StrayProgram, bool) {
	if len(f) != 11 || f[0] != "stray" || !strings.HasPrefix(f[1], "/") {
		return StrayProgram{}, false
	}
	p := StrayProgram{Path: clean(f[1]), Taken: f[3] == "1", Modified: unixTime(f[5]), Changed: unixTime(f[6]), UID: -1, Kind: "other"}
	if f[2] != f[1] && strings.HasPrefix(f[2], "/") {
		p.Real = clean(f[2])
	}
	p.Size, _ = strconv.ParseInt(f[4], 10, 64)
	if uid, err := strconv.Atoi(f[7]); err == nil && uid >= 0 {
		p.UID = uid
	}
	if m, err := strconv.ParseUint(f[8], 8, 16); err == nil {
		p.Mode = strconv.FormatUint(m, 8)
	}
	if isHex(f[9], 64) {
		p.SHA256 = f[9]
	}
	switch f[10] {
	case "elf", "script", "big", "folder", "odd":
		p.Kind = f[10]
	}
	return p, true
}
