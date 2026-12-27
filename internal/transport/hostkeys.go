package transport

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ErrHostKeyChanged means a target presented a different key than the one pinned.
var ErrHostKeyChanged = errors.New("host key changed")

// UnknownHostKeyError means a host's key is not pinned and was not approved.
type UnknownHostKeyError struct {
	Host        string
	Fingerprint string
	// KeyFile is where sshd usually keeps this kind of key on the host, for
	// comparing. A host has several keys and offers only one of them here.
	KeyFile string
	// Thumbprint is what Windows shows for the certificate of a WinRM host.
	Thumbprint string
}

// Compare is the command that shows the same on the host.
func (e *UnknownHostKeyError) Compare() string {
	if e.Thumbprint != "" {
		return `Get-ChildItem Cert:\LocalMachine\My | Format-List Subject, Thumbprint`
	}
	return "ssh-keygen -lf " + e.KeyFile
}

// Shown is what to compare it with.
func (e *UnknownHostKeyError) Shown() string {
	if e.Thumbprint != "" {
		return e.Thumbprint
	}
	return e.Fingerprint
}

// hostKeyFile names sshd's usual public key file for a kind of key.
func hostKeyFile(keyType string) string {
	kind := "*"
	switch keyType {
	case ssh.KeyAlgoED25519:
		kind = "ed25519"
	case ssh.KeyAlgoRSA:
		kind = "rsa"
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		kind = "ecdsa"
	}
	return "/etc/ssh/ssh_host_" + kind + "_key.pub"
}

func (e *UnknownHostKeyError) Error() string {
	return fmt.Sprintf("new host key for %s not yet trusted: %s", e.Host, e.Fingerprint)
}

// pinnedHostKeyCallback trusts a host's key on first use, records it in path,
// and refuses any later connection that presents a different key.
func pinnedHostKeyCallback(path string, approve func(string, ssh.PublicKey) bool, onNew func(string, ssh.PublicKey)) (ssh.HostKeyCallback, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		check, err := knownhosts.New(path)
		if err != nil {
			return err
		}
		err = check(hostname, remote, key)
		var keyErr *knownhosts.KeyError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &keyErr) && len(keyErr.Want) > 0:
			return fmt.Errorf("%w for %s: pinned %s, got %s (if the host was rebuilt, remove its line from %s)",
				ErrHostKeyChanged, hostname, ssh.FingerprintSHA256(keyErr.Want[0].Key), ssh.FingerprintSHA256(key), path)
		case errors.As(err, &keyErr):
			// The name is written into the pin file, where commas, spaces
			// and wildcards would change what the line matches.
			if !pinnable(hostname) {
				return fmt.Errorf("cannot pin a host key for %q: the name has characters a host name cannot", hostname)
			}
			if approve != nil && !approve(hostname, key) {
				return &UnknownHostKeyError{Host: hostname, Fingerprint: ssh.FingerprintSHA256(key), KeyFile: hostKeyFile(key.Type())}
			}
			line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
			af, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			defer af.Close()
			if _, err := fmt.Fprintln(af, line); err != nil {
				return err
			}
			if onNew != nil {
				onNew(hostname, key)
			}
			return nil
		default:
			return err
		}
	}, nil
}

// pinnable reports whether a name can be written as a known_hosts entry
// that matches only itself.
func pinnable(name string) bool {
	if name == "" || len(name) > 512 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune(".-_:[]%", r):
		default:
			return false
		}
	}
	return true
}
