package collect

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// AuthKey is one public key in an authorized_keys file.
type AuthKey struct {
	User        string   `json:"user"`
	File        string   `json:"file"`
	Type        string   `json:"type"`        // e.g. "ssh-ed25519"
	Fingerprint string   `json:"fingerprint"` // SHA256:...
	Comment     string   `json:"comment"`
	Options     []string `json:"options,omitempty"` // e.g. command="..."
	Line        string   `json:"line"`
}

// AuthorizedKeys reads every account's authorized_keys files.
func AuthorizedKeys(ctx context.Context, t transport.Transport) ([]AuthKey, error) {
	out, err := runOK(ctx, t, transport.AuthorizedKeys())
	if out == nil {
		return nil, err
	}
	keys, perr := parseAuthorizedKeys(out)
	return keys, errors.Join(err, perr)
}

const maxLineKept = 1024

// ParseAuthorizedKeys parses the output of the authorized-keys script.
// Comments and blank lines are skipped. Any other line that is not a key
// Driftkey can read becomes an entry of type KeyUnreadable.
func ParseAuthorizedKeys(out []byte) []AuthKey {
	keys, _ := parseAuthorizedKeys(out)
	return keys
}

func parseAuthorizedKeys(out []byte) ([]AuthKey, error) {
	var (
		keys []AuthKey
		cut  []string
	)
	for _, sec := range parseSections(out) {
		user, file, _ := strings.Cut(sec.Name, "\t")
		user, file = clean(user), clean(file)
		if sec.Cut {
			cut = append(cut, file)
		}
		var odd oddLines
		add := func(k AuthKey) {
			k.User, k.File = user, file
			keys = append(keys, k)
		}
		for _, line := range sec.Lines {
			if len(keys) >= maxRecords {
				return keys, errTooMany
			}
			// Only what the SSH server skips: other white space is part of the line.
			line = strings.Trim(line, " \t\r")
			if line == "" || line[0] == '#' {
				continue
			}
			pub, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				if odd.keep(line) {
					add(unreadableKey(line))
				}
				continue
			}
			k := AuthKey{
				Type:        pub.Type(),
				Fingerprint: ssh.FingerprintSHA256(pub),
				Comment:     clean(comment), Line: clean(line),
			}
			if r := []rune(k.Line); len(r) > maxLineKept {
				k.Line = string(r[:maxLineKept])
			}
			for _, o := range opts {
				k.Options = append(k.Options, clean(o))
			}
			add(k)
		}
		if text, hash, ok := odd.restOf(); ok {
			add(AuthKey{Type: KeyUnreadable, Fingerprint: "line:" + hash, Comment: text + ". The SSH server may accept some of them."})
		}
	}
	return keys, cutFiles(cut)
}
