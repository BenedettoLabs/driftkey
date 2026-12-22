package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// User is one /etc/passwd account.
type User struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// Users reads /etc/passwd.
func Users(ctx context.Context, t transport.Transport) ([]User, error) {
	out, err := runOK(ctx, t, transport.Passwd())
	if out == nil {
		return nil, err
	}
	users, perr := parsePasswd(out)
	return users, errors.Join(err, perr)
}

// ParsePasswd parses /etc/passwd (name:pw:uid:gid:gecos:home:shell) the way
// the C library does: a number may have spaces before it, and the fields
// after the group id may be missing. NIS lines (starting with + or -) without
// numbers are skipped. Any other line that does not fit becomes an entry with
// the uid UIDUnreadable.
func ParsePasswd(out []byte) []User {
	users, _ := parsePasswd(out)
	return users
}

func parsePasswd(out []byte) ([]User, error) {
	var (
		users []User
		odd   oddLines
		full  bool
	)
	cut := eachLine(out, func(line string) bool {
		line = strings.Trim(line, " \t\v\f\r")
		if line == "" || line[0] == '#' {
			return true
		}
		if len(users) >= maxRecords {
			full = true
			return false
		}
		f := strings.SplitN(line, ":", 7)
		if len(f) >= 4 && f[0] != "" {
			uid, ok1 := passwdNumber(f[2])
			gid, ok2 := passwdNumber(f[3])
			if ok1 && ok2 {
				f = append(f, "", "", "")
				users = append(users, User{Name: clean(f[0]), UID: uid, GID: gid, Home: clean(f[5]), Shell: clean(f[6])})
				return true
			}
		}
		if line[0] == '+' || line[0] == '-' {
			return true
		}
		if odd.keep(line) {
			// The second field can hold a password hash: name the line by its first.
			name, _, _ := strings.Cut(line, ":")
			users = append(users, User{Name: "unreadable line " + lineHash(line) + " (" + lineStart(name) + ")", UID: UIDUnreadable, GID: UIDUnreadable})
		}
		return true
	})
	if text, hash, ok := odd.restOf(); ok {
		users = append(users, User{Name: text + " " + hash, UID: UIDUnreadable, GID: UIDUnreadable})
	}
	if full || cut > 0 {
		return users, errTooMany
	}
	return users, nil
}

// passwdNumber reads a user or group id as the C library's strtoul does:
// white space and a plus sign may come first. Negative numbers and ones over
// 32 bits, which systems disagree about, are refused.
func passwdNumber(s string) (int, bool) {
	s = strings.TrimPrefix(strings.TrimLeft(s, " \t\v\f\r"), "+")
	if s == "" || s[0] == '+' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return int(n), err == nil
}
