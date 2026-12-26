package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// ImmutableFile is a file or folder that not even root can change before its
// chattr setting is taken off.
type ImmutableFile struct {
	Path string `json:"path"`
	// AppendOnly says it can still grow (chattr +a); others cannot change at
	// all (chattr +i).
	AppendOnly bool   `json:"append_only,omitempty"`
	Owner      string `json:"owner,omitempty"`
	Mode       string `json:"mode,omitempty"`
	// Changed is when the file or its settings last changed.
	Changed time.Time `json:"changed,omitzero"`
}

const maxImmutable = 200

// ImmutableFiles lists locked files in the places an intruder uses to stay.
func ImmutableFiles(ctx context.Context, t transport.Transport) ([]ImmutableFile, error) {
	out, err := runOK(ctx, t, transport.ImmutableFiles())
	if out == nil {
		return nil, err
	}
	list, perr := ParseImmutableFiles(out)
	return list, errors.Join(err, perr)
}

var immutableNotes = map[string]string{
	"#SKIP tools": "locked files were not looked for: lsattr, find or awk is missing on the host",
	"#SKIP fs":    "locked files were not looked for: the host's file system does not say which are locked",
	"#CAP files":  "more than 200 locked files, the rest are not listed",
	"#CAP time":   "looking for locked files took too long, some may be missing",
}

// ParseImmutableFiles parses the output of the script. Lines that do not fit
// are skipped.
func ParseImmutableFiles(out []byte) ([]ImmutableFile, error) {
	var (
		list  []ImmutableFile
		errs  []error
		noted = map[string]bool{}
		ended bool
	)
	eachLine(out, func(line string) bool {
		if line == "#END" {
			ended = true
			return false
		}
		if msg := immutableNotes[line]; msg != "" && !noted[line] {
			noted[line] = true
			errs = append(errs, errors.New(msg))
			return true
		}
		f := strings.Split(line, "\t")
		if len(f) != 5 || f[0] != "locked" || f[1] != "i" && f[1] != "a" && f[1] != "ia" || !strings.HasPrefix(f[4], "/") || len(list) >= maxImmutable {
			return true
		}
		file := ImmutableFile{Path: clean(f[4]), AppendOnly: f[1] == "a"}
		file.Owner, file.Mode = splitOwnerMode(f[2])
		if at, err := strconv.ParseInt(f[3], 10, 64); err == nil && at > 0 && at < 1<<32 {
			file.Changed = time.Unix(at, 0).UTC()
		}
		list = append(list, file)
		return true
	})
	if !ended {
		errs = append(errs, errors.New("looking for locked files did not finish"))
	}
	return list, errors.Join(errs...)
}
