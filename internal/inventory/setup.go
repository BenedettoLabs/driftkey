package inventory

import (
	"errors"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// DefaultScanUser is the account the setup script creates.
const DefaultScanUser = "driftkey"

// SetupScript returns the script that prepares a target: a key-only account
// that may use sudo without a password. publicKey is one line of a .pub file;
// from, if set, limits the addresses or CIDR ranges the key is accepted from.
// With locked, sudo allows only the scripts of this version of Driftkey.
// The user runs it; Driftkey never changes a target.
func SetupScript(publicKey, from, user string, locked bool) (string, error) {
	if user == "" {
		user = DefaultScanUser
	}
	// No dots: sudo ignores files in /etc/sudoers.d whose name has one.
	if !userRe.MatchString(user) || user == "root" || strings.ContainsAny(user, "$.") {
		return "", errors.New("choose a new user name made of letters, numbers, dashes and underscores")
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return "", errors.New("that is not an SSH public key")
	}
	// Re-encoded, so nothing else in the input reaches the script.
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	options := "restrict"
	if from, err = sourceAddresses(from); err != nil {
		return "", err
	}
	if from != "" {
		options += `,from="` + from + `"`
	}
	access, program, rule, undo := fullAccess, removeProgram, "ALL", ""
	if locked {
		access, rule, undo = lockedAccess, transport.LockedPath, "rm "+transport.LockedPath+"; "
		program = strings.Replace(writeProgram, "@PROGRAM@", transport.LockedProgram(), 1)
	}
	out := strings.NewReplacer("@ACCESS@", access, "@PROGRAM@", program, "@RULE@", rule, "@UNDO@", undo).Replace(setupTemplate)
	return strings.NewReplacer("@USER@", user, "@LINE@", options+" "+line+" driftkey", "@PATH@", transport.LockedPath).Replace(out), nil
}

// sourceAddresses checks a comma separated list of addresses and ranges.
func sourceAddresses(from string) (string, error) {
	if from = strings.ReplaceAll(from, " ", ""); from == "" {
		return "", nil
	}
	for _, a := range strings.Split(from, ",") {
		if net.ParseIP(a) == nil {
			if _, _, err := net.ParseCIDR(a); err != nil {
				return "", errors.New("the source address must be an IP address or CIDR range")
			}
		}
	}
	return from, nil
}

const fullAccess = `# can use sudo without a password. Driftkey needs root to see every process,
# socket and file, so treat that key as root access to this host.`

const lockedAccess = `# can run one program as root: @PATH@, written below. It
# runs Driftkey's own read-only scripts and refuses everything else, so the
# key can be used to read what a scan reads, but not to change this host.
# After updating Driftkey, make this script again and run it here.`

// The new program replaces the old one in one step, and before the sudo rule
// that allows it.
const writeProgram = `mkdir -p /usr/local/sbin
cat > "@PATH@.new" <<'DRIFTKEY-READ'
@PROGRAM@DRIFTKEY-READ
chown root:root "@PATH@.new"
chmod 755 "@PATH@.new"
mv -f "@PATH@.new" "@PATH@"
if command -v restorecon >/dev/null 2>&1; then restorecon "@PATH@"; fi
command -v sha256sum >/dev/null 2>&1 || { echo "install sha256sum (coreutils) first" >&2; exit 1; }`

// A program left from a locked setup would keep the host locked.
const removeProgram = `rm -f "@PATH@"`

const setupTemplate = `#!/bin/sh
# Prepare this host for Driftkey scans. Run as root:  sudo sh setup-target.sh
#
# It creates the user "@USER@", which can log in only with Driftkey's key and
@ACCESS@
#
# To undo:  @UNDO@rm /etc/sudoers.d/@USER@; pkill -u @USER@; userdel -r @USER@
set -eu
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
command -v sudo >/dev/null 2>&1 || { echo "install sudo first" >&2; exit 1; }

u='@USER@'
if id "$u" >/dev/null 2>&1; then
  # Only an account this script made before may be updated: changing
  # someone's real account would lock them out.
  h=$(awk -F: -v u="$u" '$1 == u { print $6 }' /etc/passwd)
  if ! grep -q ' driftkey$' "$h/.ssh/authorized_keys" 2>/dev/null; then
    echo "the user $u already exists and was not made for Driftkey; choose another name" >&2
    exit 1
  fi
else
  if command -v useradd >/dev/null 2>&1; then
    useradd --create-home --shell /bin/sh "$u"
  else
    adduser -D -s /bin/sh "$u"
  fi
fi
# "*" allows key login but no password. "!" would lock the account, which
# some SSH servers refuse even with a key.
if command -v usermod >/dev/null 2>&1; then
  usermod -p '*' "$u"
else
  echo "$u:*" | chpasswd -e
fi

home=$(awk -F: -v u="$u" '$1 == u { print $6 }' /etc/passwd)
group=$(id -gn "$u")
mkdir -p "$home/.ssh"
cat > "$home/.ssh/authorized_keys" <<'KEY'
@LINE@
KEY
chown "$u:$group" "$home/.ssh" "$home/.ssh/authorized_keys"
chmod 700 "$home/.ssh"
chmod 600 "$home/.ssh/authorized_keys"
if command -v restorecon >/dev/null 2>&1; then restorecon -R "$home/.ssh"; fi

@PROGRAM@

mkdir -p /etc/sudoers.d
tmp=$(mktemp)
echo "$u ALL=(root) NOPASSWD: @RULE@" > "$tmp"
if command -v visudo >/dev/null 2>&1; then
  visudo -cf "$tmp" >/dev/null
fi
cp "$tmp" "/etc/sudoers.d/$u"
chmod 440 "/etc/sudoers.d/$u"
rm -f "$tmp"
echo "Driftkey can now scan this host as $u."
`
