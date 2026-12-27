package transport

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// A locked host does not trust the Driftkey key with root. Its sudo rule
// allows one program, LockedPath, which the setup script puts there. That
// program runs a script only if it is, to the byte, one of Driftkey's own
// read-only scripts, so whoever steals the key can read what a scan reads and
// change nothing.

// LockedPath is where the setup script puts the program.
const LockedPath = "/usr/local/sbin/driftkey-read"

// refusedExit is the exit code of the program when it refuses something.
const refusedExit = 98

// lockedCommands returns every command that needs root, one per script.
// file_head is left out: it would show any file on the host to whoever holds
// the key, and the check for secret files is only made on this side.
func lockedCommands() []Command {
	// Kubernetes comes right after the processes, while their pods still run.
	cmds := []Command{Processes(), Kubernetes(), Sockets(), CronTabs(), SystemdUnits(), AuthorizedKeys(), WatchedFiles(), ProcessMemory(), SUIDFiles(),
		HiddenProcesses(), AutorunFiles(), FileOwners(), Logins(), Tracks(), ChangedPrograms(), StrayPrograms(), ImmutableFiles(), PacketSockets(), ModuleView()}
	for _, s := range FollowUps {
		if s.ID != "file_head" && s.script != "" {
			cmds = append(cmds, Command{id: s.Arg, argv: []string{"sh", "-c", s.script}})
		}
	}
	return append(cmds, Command{id: ArgPath, argv: []string{"sh", "-c", fileSecretScript}})
}

func linuxFollowUps() int {
	n := 0
	for _, s := range FollowUps {
		if s.script != "" {
			n++
		}
	}
	return n
}

// lockedBody is a script as it is sent to the program: "$(cat)" there drops
// all newlines at the end, and one is put back.
func lockedBody(script string) string { return strings.TrimRight(script, "\n") + "\n" }

func scriptSum(script string) string {
	sum := sha256.Sum256([]byte(lockedBody(script)))
	return hex.EncodeToString(sum[:])
}

// LockedProgram returns the program for this version of Driftkey.
func LockedProgram() string {
	var list []string
	scans := len(lockedCommands()) - linuxFollowUps() // file_head out, the secret one in
	for i, c := range lockedCommands() {
		kind := "none"
		if i >= scans && c.id != ArgNone {
			kind = c.id
		}
		list = append(list, scriptSum(c.argv[2])+" "+kind)
	}
	return lockedProgram(list)
}

func lockedProgram(list []string) string {
	return strings.Replace(lockedTemplate, "@LIST@", strings.Join(list, "\n"), 1)
}

// The argument is checked here again: the checks Driftkey makes before it
// connects do not bind someone who only has its key.
const lockedTemplate = `#!/bin/sh
# Runs Driftkey's own read-only scripts as root, and nothing else. Each line
# of the list is the SHA-256 of a script and the kind of argument it takes.
# Made by "driftkey setup --locked"; run that again after updating Driftkey.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
_dk_list="@LIST@"
_dk_no() { echo "driftkey-read: refused: $1" >&2; exit 98; }
if [ "$#" -gt 1 ]; then _dk_no "too many arguments"; fi
if [ "${1-}" = --list ]; then printf "%s\n" "$_dk_list"; exit 0; fi
_dk=$(head -c 262144)
_dk_sum=$(printf "%s\n" "$_dk" | sha256sum | cut -c1-64)
case $_dk_sum in ""|*[!0-9a-f]*) _dk_no "cannot check the script";; esac
_dk_kind=$(printf "%s\n" "$_dk_list" | sed -n "s/^$_dk_sum //p" | head -n 1)
case $_dk_kind in
"") _dk_no "not a script of the Driftkey version that set up this host";;
none) if [ "$#" != 0 ]; then _dk_no "no argument expected"; fi;;
*)
  case ${1-} in ""|-*|*[!A-Za-z0-9._/@:+,=%~-]*) _dk_no "argument";; esac
  case $_dk_kind in
  pid) case $1 in *[!0-9]*) _dk_no "argument";; esac;;
  path|dir) case $1 in /*) ;; *) _dk_no "argument";; esac
    case $1/ in */../*|*/./*|*//*/) _dk_no "argument";; esac;;
  user|unit) case $1 in [!A-Za-z0-9_]*|*[!A-Za-z0-9._@:-]*) _dk_no "argument";; esac;;
  *) _dk_no "argument";;
  esac;;
esac
eval "$_dk"
`

// lockedHere asks whether the program is on the host, lockedList whether this
// account may run it, and which scripts it knows.
func lockedHere() Command {
	return Command{id: "locked-here", argv: []string{"test", "-x", LockedPath}}
}

func lockedList() Command {
	return Command{id: "locked-list", argv: []string{"sudo", "-n", LockedPath, "--list"}}
}

func parseLockedList(out string) map[string]bool {
	known := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		if sum, _, ok := strings.Cut(l, " "); ok && len(sum) == sha256.Size*2 && len(known) < 1000 {
			known[sum] = true
		}
	}
	return known
}

// lockedSent is sent for a locked host.
func (c Command) lockedSent(known map[string]bool) (argv []string, stdin string, err error) {
	if c.id == "followup-file_head" {
		return nil, "", errors.New("this host is set up in locked mode, which does not let Driftkey show file contents")
	}
	if len(c.argv) < 3 || c.argv[0] != "sh" || c.argv[1] != "-c" || !known[scriptSum(c.argv[2])] {
		return nil, "", errors.New("this host is set up in locked mode by another version of Driftkey; make the setup script again and run it there")
	}
	argv = []string{"sudo", "-n", LockedPath}
	if len(c.argv) > 4 {
		argv = append(argv, c.argv[4:]...)
	}
	return argv, lockedBody(c.argv[2]), nil
}
