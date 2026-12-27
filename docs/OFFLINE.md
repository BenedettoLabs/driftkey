# Servers Driftkey cannot reach

For a Linux server or a Windows computer that Driftkey cannot connect to, such as one that was cut off after a
break-in: run a script there, bring back one file, and import it.

## How

1. Make the script: `driftkey collect-script > collect.sh`, or **Hosts**, **Add hosts**,
   **A server Driftkey cannot reach** in the dashboard.
2. Read it. Copy it to the server, compare its SHA-256 (`sha256sum collect.sh`) with the one Driftkey
   showed, and run it as root: `sudo sh collect.sh`. Do this in a folder that only you or root can
   write to, such as `/root`, not `/tmp`: whoever can write there could swap the script or the file. It takes seconds to a few minutes and prints the name and SHA-256
   of the file it wrote.
3. Bring the file back, compare its SHA-256, and run `driftkey import <file>` or use the
   same place in the dashboard. `--name` sets the host's name; for a
   host you already have, you must give it, because a hacked server can write any name in its file.
4. Delete the file from the server and from whatever carried it.

**On Windows:** make the script with `driftkey collect-script --windows > collect.ps1`, or download
`collect.ps1` in the dashboard. Compare `Get-FileHash collect.ps1`, open Windows PowerShell with "Run
as administrator", and run `powershell -NoProfile -ExecutionPolicy Bypass -File collect.ps1` in a folder
only administrators can write to. It needs Windows PowerShell 5.1, and writes one file that only you and
administrators can read.

On Linux the script needs only `sh` and the usual tools, BusyBox included. It runs exactly the commands of a
scan over SSH, changes nothing, and writes only the output file and a private folder in `/tmp`, which
it removes. It never overwrites a file, and refuses a folder whose rules let others read new files. Each step may take 5 minutes where the server has `timeout`.

**The file is confidential.** It lists accounts, running programs with their command lines, SSH
public keys, sudo rules, scheduled jobs and logins, and is not encrypted. The script makes it readable only by the account
that ran it. It stays unencrypted when you copy it.

## Afterwards

The host is listed as `file:<name>` with the time of collection, counts toward the host limit, and has
a baseline like any other. Import a newer file to see what changed. Driftkey refuses a file that is
not newer than the last one, or that claims an impossible time.

Not possible for an imported host: rescanning, schedules and follow-up checks. AI prompts and MCP
tools say that the data came from a file.

If the same server is also scanned over SSH, that is a separate host with its own baseline.

## Limits

- Whoever controls the server can change what the script sees, and the file. The SHA-256 shows that
  the file was not changed on the way, not that it tells the truth.
- `scan --local` leaves out Driftkey's own processes, and other running copies of it only when root, the
  account that runs the scan or the owner of the program started them.
- Without root the file lacks most of what other accounts run and many files.
- A step that failed or is missing is reported, and nothing is taken as gone because of it.
- A file from the script of another Driftkey version is read, with a note. Make the script again after
  updating Driftkey.
- At most 64 MB as sent, 128 MB unpacked and 16 MB per step.

## File format, version 1

Plain text lines and raw blocks, compressed with gzip where the server has it.

```
driftkey-collect 1
scripts <SHA-256 of the commands>
time <seconds since 1970, at the start>
pid <process id of the script>
step <name> <exit code> <bytes of output> <bytes of errors>
<output>
<errors>
...
end <number of steps> <seconds since 1970>
```

After each block comes one line end that is not counted in its length. Nothing follows the `end`
line. Unknown steps are ignored; a step that appears twice, or a length that does not fit, makes
Driftkey refuse the file. A file with another version number is refused with advice on what to do.
