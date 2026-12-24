package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Owners says which packages put files on the host, by the host's own records.
type Owners struct {
	// Now is the host's clock when it was asked.
	Now time.Time `json:"now,omitzero"`
	// Merged names the folders in / that are links into /usr. Paths in Files
	// have /usr there.
	Merged []string    `json:"merged,omitempty"`
	Files  []OwnedFile `json:"files,omitempty"`
}

// OwnedFile is a file whose content is what its package holds.
type OwnedFile struct {
	Path    string `json:"path,omitempty"`
	Package string `json:"package"`
	// Installed is when the package was last installed or updated.
	Installed time.Time `json:"installed"`
	// Module is the name of the loaded kernel module that the file holds.
	Module string `json:"module,omitempty"`
}

const maxOwnedFiles = 20_000

// FileOwners asks which packages put the host's units, programs and modules
// there. It is nil when the host cannot tell.
func FileOwners(ctx context.Context, t transport.Transport) (*Owners, error) {
	out, err := runOK(ctx, t, transport.FileOwners())
	if out == nil {
		return nil, err
	}
	o, perr := ParseFileOwners(out)
	return o, errors.Join(err, perr)
}

// ParseFileOwners parses the output of the script. Lines that do not fit are
// skipped. Too little is no danger here: it only leaves alerts ungrouped.
func ParseFileOwners(out []byte) (*Owners, error) {
	o := &Owners{}
	ended := false
	eachLine(out, func(line string) bool {
		f := strings.Split(line, "\t")
		switch {
		case line == "#END":
			ended = true
			return false
		case strings.HasPrefix(line, "#NOW "):
			o.Now = unixTime(line[5:])
		case strings.HasPrefix(line, "#MERGED"):
			for _, d := range strings.Fields(line[7:]) {
				if len(d) < 10 && len(o.Merged) < 10 {
					o.Merged = append(o.Merged, clean(d))
				}
			}
		case f[0] == "own" && len(f) == 5 && strings.HasPrefix(f[1], "/") && packageName(f[2]) && len(o.Files) < maxOwnedFiles:
			if at := unixTime(f[3]); !at.IsZero() {
				o.Files = append(o.Files, OwnedFile{Path: clean(f[1]), Package: f[2], Installed: at, Module: clean(f[4])})
			}
		}
		return true
	})
	if !ended {
		return nil, errors.New("asking which packages installed what did not finish: got " + strconv.Itoa(len(o.Files)) + " files")
	}
	if len(o.Files) == 0 {
		return nil, nil
	}
	return o, nil
}

// packageName reports a name that package managers allow, so that one can be
// shown in a sentence as it is.
func packageName(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("+-._", r) {
			return false
		}
	}
	return true
}
