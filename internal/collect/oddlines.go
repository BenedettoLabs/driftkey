package collect

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// A line of a crontab, authorized_keys or passwd file that Driftkey cannot
// read is kept as an entry of its own, because the program that owns the file
// may read it differently. These values mark such entries. The fields that
// hold them can never have these values for a line that was read: a schedule
// starts with a digit, "*", "~", "-" or "@", a key type is an SSH algorithm
// name, and a user id is not negative.
const (
	CronEnvironment = "environment" // CronEntry.Schedule of a variable
	CronUnreadable  = "unreadable"  // CronEntry.Schedule
	KeyUnreadable   = "unreadable"  // AuthKey.Type
	UIDUnreadable   = -1            // User.UID
)

// maxOddLines is how many unreadable lines of one file are kept one by one.
// The rest share one entry, whose hash covers all of them.
const maxOddLines = 50

// oddLines collects one file's unreadable lines.
type oddLines struct {
	n    int
	rest []string
}

// keep reports whether line gets an entry of its own.
func (o *oddLines) keep(line string) bool {
	if o.n++; o.n <= maxOddLines {
		return true
	}
	o.rest = append(o.rest, line)
	return false
}

func lineHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// lineStart is the first few characters of an unreadable line: enough to find
// it, and too few to copy a secret that was pasted into the wrong file.
func lineStart(s string) string {
	s = strings.TrimSpace(clean(s))
	if r := []rune(s); len(r) > 24 {
		return string(r[:24]) + "..."
	}
	return s
}

// unreadableKey describes a line of an authorized_keys file that is not a key
// Driftkey can read.
func unreadableKey(line string) AuthKey {
	about := "Driftkey cannot read this line, but the SSH server may accept it."
	if typ, fp := keyInside(line); fp != "" {
		about = "Driftkey cannot read this " + clean(typ) + " key (" + fp + "), but the SSH server may accept it."
	}
	return AuthKey{
		Type: KeyUnreadable, Fingerprint: "line:" + lineHash(line),
		Comment: about + " It starts with: " + lineStart(line), Line: lineStart(line),
	}
}

// keyInside looks for a key type followed by a key of that type.
func keyInside(line string) (typ, fingerprint string) {
	f := strings.Fields(line)
	for i := 1; i < len(f); i++ {
		blob, err := base64.StdEncoding.DecodeString(f[i])
		if err != nil || len(blob) < 4 {
			continue
		}
		n := binary.BigEndian.Uint32(blob)
		if uint64(n) <= uint64(len(blob)-4) && n > 0 && string(blob[4:4+n]) == f[i-1] {
			sum := sha256.Sum256(blob)
			return f[i-1], "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		}
	}
	return "", ""
}

// restOf describes the unreadable lines after the first maxOddLines.
func (o *oddLines) restOf() (text, hash string, ok bool) {
	if len(o.rest) == 0 {
		return "", "", false
	}
	return fmt.Sprintf("%d more lines that Driftkey cannot read", len(o.rest)), lineHash(strings.Join(o.rest, "\n")), true
}

// cutFiles is the error for files that were not read to the end, nil when
// there are none.
func cutFiles(names []string) error {
	if len(names) == 0 {
		return nil
	}
	more := ""
	if len(names) > 3 {
		more = fmt.Sprintf(" and %d more", len(names)-3)
		names = names[:3]
	}
	return fmt.Errorf("too big to read to the end: %s%s", strings.Join(names, ", "), more)
}
