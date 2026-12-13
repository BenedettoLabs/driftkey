package collect

import (
	"context"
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
	return ParsePasswd(out), err
}

// ParsePasswd parses /etc/passwd (name:pw:uid:gid:gecos:home:shell).
// Malformed lines are skipped.
func ParsePasswd(out []byte) []User {
	var users []User
	eachLine(out, func(line string) bool {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || len(users) >= maxRecords {
			return len(users) < maxRecords
		}
		f := strings.Split(line, ":")
		if len(f) < 7 || f[0] == "" {
			return true
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil || uid < 0 || gid < 0 {
			return true
		}
		users = append(users, User{Name: clean(f[0]), UID: uid, GID: gid, Home: clean(f[5]), Shell: clean(f[6])})
		return true
	})
	return users
}
