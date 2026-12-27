package transport

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// The collection script runs what a scan runs on a host Driftkey cannot
// reach, and writes the results to one file. ReadCollected reads that file.

// collectFormat is the version of the file. Raise it when an older reader or
// an older file would be misread; docs/OFFLINE.md describes the format.
const collectFormat = 1

// collectCommands are the commands a scan runs, in the order the script runs
// them. The slowest, the search for set-user-ID files, goes last.
func collectCommands() []Command {
	cmds := []Command{Uname(), UserID(), KernelRelease(), Passwd(), KernelModules()}
	last := SUIDFiles()
	for _, c := range lockedCommands()[:len(lockedCommands())-linuxFollowUps()] {
		if c.id != last.id {
			cmds = append(cmds, c)
		}
	}
	return append(cmds, last)
}

// collectSum identifies the scripts in the collection script.
func collectSum() string {
	h := sha256.New()
	for _, c := range collectCommands() {
		h.Write([]byte(c.id + "\x00" + c.String() + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// collectEnd ends each script inside the collection script. No script has
// such a line.
const collectEnd = "DRIFTKEY_END_OF_SCRIPT"

// CollectScriptSum is the SHA-256 of a collection script, to compare on the
// host before running it.
func CollectScriptSum(script string) string {
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])
}

// CollectScript returns the collection script. version is only a comment.
func CollectScript(version string) string {
	var steps strings.Builder
	for _, c := range collectCommands() {
		argv, stdin := c.sent()
		if stdin == "" {
			steps.WriteString("\nrun " + c.id + " " + Command{argv: argv}.String() + " < /dev/null\n")
			continue
		}
		steps.WriteString("\nscript " + c.id + " <<\"" + collectEnd + "\"\n" + stdin + "\n" + collectEnd + "\n")
	}
	return strings.NewReplacer(
		"@VERSION@", plainVersion(version),
		"@FORMAT@", strconv.Itoa(collectFormat),
		"@SUM@", collectSum(),
		"@MAX@", strconv.Itoa(MaxOutput+1), // one more, to tell that it was cut
		"@BLOCKS@", strconv.Itoa(4*MaxOutput/512),
		"@RUNNER@", runner,
		"@STEPS@", steps.String(),
	).Replace(collectTemplate)
}

func plainVersion(version string) string {
	return strings.Map(func(r rune) rune {
		if r > ' ' && r < 0x7f {
			return r
		}
		return -1
	}, version)
}

const collectTemplate = `#!/bin/sh
# Driftkey collection script, made by Driftkey @VERSION@.
#
# WHAT IT DOES: collects what a Driftkey scan reads, on a server Driftkey
# cannot reach. It runs the same fixed commands as a scan and writes what they
# print to one file. You then import that file into Driftkey elsewhere.
#
# WHAT IT CHANGES: nothing on the server is changed. It only adds one output
# file, in the folder you run it in, and a private temporary folder under
# /tmp, which it removes when it ends. It installs nothing and sends nothing.
#
# HOW TO RUN IT: read it, copy it to the server and run it as root:
#
#   sudo sh collect.sh
#
# First compare its SHA-256 with the one Driftkey showed (sha256sum collect.sh),
# and run it in a folder only you or root can write to, such as /root. Without
# root it still works, but misses most of what other accounts run.
#
# KEEP THE FILE PRIVATE: it lists accounts, running programs with their
# command lines, SSH public keys, sudo rules, scheduled jobs and logins.
#
# The commands start below the line "The steps". Each one is copied exactly
# from the Driftkey program.

set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

dir=
job=
steps=0
say() { printf "%s\n" "$1" >&2; }
fail() { say "driftkey: $1"; exit 1; }
cleanup() {
  if [ -n "$job" ]; then kill "$job" 2>/dev/null; fi
  if [ -n "$dir" ]; then rm -rf "$dir"; fi
}
trap cleanup EXIT
trap "exit 1" HUP INT TERM

[ "$(uname -s)" = Linux ] || fail "this script is for Linux servers"
dir=$(mktemp -d /tmp/driftkey.XXXXXX) && [ -d "$dir" ] || fail "cannot make a temporary folder in /tmp"
if [ "$(id -u)" != 0 ]; then say "Not running as root: much will be missing. Better: sudo sh $0"; fi

# Each step may take 5 minutes, where the server has the timeout command.
limit=
if timeout 5 true 2>/dev/null; then limit="timeout 300"; fi

# How a scan starts each script: it reads the script and runs it if complete.
runner='@RUNNER@'

# run NAME COMMAND...: runs a command and adds a header line with the name,
# exit code and sizes, then exactly that many bytes of output and errors.
run() {
  name=$1; shift
  say "  $name"
  cat > "$dir/in"
  ( cd /; ulimit -f @BLOCKS@ 2>/dev/null; exec $limit "$@" ) < "$dir/in" > "$dir/out" 2> "$dir/err" &
  job=$!
  wait "$job"; code=$?
  job=
  out=$(($(wc -c < "$dir/out"))); if [ "$out" -gt @MAX@ ]; then out=@MAX@; fi
  err=$(($(wc -c < "$dir/err"))); if [ "$err" -gt 2000 ]; then err=2000; fi
  {
    printf "step %s %s %s %s\n" "$name" "$code" "$out" "$err"
    head -c "$out" "$dir/out" && printf "\n" && head -c "$err" "$dir/err" && printf "\n"
  } >> "$dir/all" || fail "cannot write to $dir; is the disk full?"
  steps=$((steps+1))
}
script() { run "$1" sh -c "$runner" "driftkey-$1"; }

# save FILE FROM: writes a file that only this account can read. Rules on a
# folder (a default ACL) can give new files to others whatever umask says, so
# that is checked on the open file, before anything is in it.
save() {
  (
    set -C
    exec 3> "$1" || exit 2
    case $(ls -lL /proc/self/fd/3) in -rw-------*) ;; *) exit 4;; esac
    cat "$2" >&3 || exit 3
  ) 2>/dev/null
  case $? in
    0) ;;
    3) rm -f "./$1"; fail "cannot write all of $1; is the disk full?";;
    4) rm -f "./$1"; fail "others could read a file in this folder; run the script from one of your own, such as /root, and copy the file from there";;
    *) fail "cannot write in this folder; run the script from one you may write to";;
  esac
}

# The names end in random characters, so nobody can have put a file or link
# there before, and set -C refuses to write to anything that exists.
random=
read -r random 2>/dev/null < /proc/sys/kernel/random/uuid
random=${random%%-*}
[ -n "$random" ] || fail "cannot read /proc"
# Better to learn now than at the end that this folder will not do.
save "driftkey-test-$random" /dev/null
rm -f "./driftkey-test-$random"

say "Collecting. This can take a few minutes."
printf "driftkey-collect @FORMAT@\nscripts @SUM@\ntime %s\npid %s\n" "$(date +%s)" "$$" > "$dir/all" || fail "cannot write to $dir"

# ---------------------------------------------------------------- The steps
@STEPS@
# ------------------------------------------------------- Writing the file
printf "end %s %s\n" "$steps" "$(date +%s)" >> "$dir/all" || fail "cannot write to $dir; is the disk full?"

file=driftkey-$(uname -n | tr -cd "A-Za-z0-9._-" | head -c 60)-$(date -u +%Y%m%d)-$random
if gzip -c < "$dir/all" > "$dir/send" 2>/dev/null; then file=$file.gz; else mv "$dir/all" "$dir/send"; fi
save "$file" "$dir/send"
sum=$(sha256sum < "$dir/send" 2>/dev/null)

say ""
say "Done. The results are in this one file, readable only by the account that ran this:"
printf "%s\n" "$PWD/$file"
say "SHA-256: ${sum%% *}"
say ""
say "Treat it as confidential. Copy it (scp, or a USB stick) to the computer with"
say "Driftkey, compare the SHA-256 there, and run:"
say "  driftkey import $file"
say "or use Hosts, Add hosts, Import a collected file in the dashboard. Then delete it here."
`
