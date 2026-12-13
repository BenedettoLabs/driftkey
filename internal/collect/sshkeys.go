package collect

import (
	"context"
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
	return ParseAuthorizedKeys(out), err
}

const maxLineKept = 1024

// ParseAuthorizedKeys parses the output of the authorized-keys script.
// Comments, blank lines and lines that are not a valid key are skipped.
func ParseAuthorizedKeys(out []byte) []AuthKey {
	var keys []AuthKey
	for _, sec := range parseSections(out) {
		user, file, _ := strings.Cut(sec.Name, "\t")
		for _, line := range sec.Lines {
			if len(keys) >= maxRecords {
				return keys
			}
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' {
				continue
			}
			pub, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				continue
			}
			k := AuthKey{
				User: clean(user), File: clean(file), Type: pub.Type(),
				Fingerprint: ssh.FingerprintSHA256(pub),
				Comment:     clean(comment), Line: clean(line),
			}
			if r := []rune(k.Line); len(r) > maxLineKept {
				k.Line = string(r[:maxLineKept])
			}
			for _, o := range opts {
				k.Options = append(k.Options, clean(o))
			}
			keys = append(keys, k)
		}
	}
	return keys
}
