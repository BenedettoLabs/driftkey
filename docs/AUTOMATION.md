# Automation

How to run `driftkey scan` from a playbook, a CI job or cron.

```sh
driftkey scan web1 web2 db1 --format jsonl       # several hosts
driftkey scan --group production --fail-on high   # a group made on the Hosts page
```

Several hosts are scanned two at a time, each once. One host failing does not
stop the others. The limit of 25 managed hosts applies as everywhere else.

`driftkey scan --local` scans the Linux computer Driftkey runs on, as
`this-computer`, also together with other hosts. `driftkey import <file>` reads a
file from a server Driftkey cannot reach ([OFFLINE.md](OFFLINE.md)); it has the
same `--format`, `--fail-on` and exit codes 0, 1 and 2. `--group` skips imported hosts and
says so.

## Host keys

A script cannot answer a fingerprint question. Without a terminal, a host whose
key is not pinned yet fails, and the error names the fingerprint. Scan it once
by hand first, or pass `--accept-new-host-keys` to trust new keys unseen. A
changed key is always refused. In a terminal you are asked, one host at a time.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Every host was scanned and none has an active finding (with `--fail-on`: none that severe). |
| 1 | The command failed: a bad flag or group name, the database, or, for a single host, a scan that failed. |
| 2 | Every host was scanned and at least one has an active finding (with `--fail-on`: one that severe or worse). |
| 3 | Several hosts or `--group`: at least one host was not scanned. |

**3 wins over 2.** When some hosts fail and others have findings, the code is 3
and the findings are still in the output, so read the output on 3 too.
Findings you accepted into the baseline are not active and never cause 2.

A scan that could not read everything (no root, a missing tool) still counts as
scanned. What it missed is listed in `collector_errors`.

## Output formats

- `--format text`: for people.
- `--format json`: for one host, the report object as before. For several hosts
  or `--group`, an array in the order given, each element
  `{"target": ..., "report": {...}}` or `{"target": ..., "error": "..."}`.
  It holds findings as collected: **nothing is masked**.
- `--format jsonl`: one JSON object per line. A host's lines are written when
  that host finishes: one per finding, then one `scan_summary`. A host that could
  not be scanned gets only a summary with `"status": "failed"`. Common kinds of
  secrets are masked. No AI model is called.

## Events (schema version 1)

`schema_version` goes up when a field is removed, renamed or changes meaning.
New fields can appear without it, so ignore the ones you do not know.

### `finding`

| Field | Meaning |
|-------|---------|
| `schema_version`, `type` | `1`, `"finding"` |
| `scan_id` | The scan in this computer's database |
| `host`, `hostname` | The name you scanned, and what the host calls itself |
| `scanned_at` | When the scan started (UTC) |
| `check_id` | Driftkey's check, such as `P5` |
| `technique`, `technique_name` | MITRE ATT&CK ID and name; the name is left out if unknown |
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `title`, `detail` | What was found, and why it matters |
| `evidence` | Object of strings; its keys depend on the check. A change that came with installed software also has `from_package`, `package_installed` and `install_group`, which is the same for all that came together |
| `baseline_status` | `new` (not decided), `suspicious` or `baselined` (accepted) |
| `active` | `false` for accepted findings |
| `new` | `true` if no earlier stored scan of this host reported this finding |
| `first_seen` | Start of the earliest stored scan that reported it |
| `finding_key` | Stable ID for deduplication |

`finding_key` is made from the host name, the check and what it found, without
process IDs. The same thing on a later scan has the same key. Two matching
processes in one scan share a key too. Scanning a host under another name
(`web1` and `admin@web1`) gives different keys.

### `scan_summary`

`schema_version`, `type`, `scan_id` (0 for a failed scan), `host`, `hostname`,
`status` (`ok` or `failed`), `error` (failed only), `started_at`,
`collected_at`, `duration_ms`, `root` (whether the scan had root), `mode`
(`deep` for a first scan, else `normal`), `collector_errors`, `findings` (active
findings counted by severity) and `known_findings` (accepted ones).

### Example

A made-up reverse shell, as the program writes it:

```json
{"schema_version":1,"type":"finding","scan_id":1,"host":"web1","hostname":"web1","scanned_at":"2026-12-22T09:30:00Z","check_id":"P5","technique":"T1059.004","technique_name":"Unix Shell","severity":"critical","title":"Possible reverse shell: bash has its input or output on a network socket (fd 0)","detail":"A command shell whose input and output are wired to a network connection lets whoever is on the other end type commands on this machine. This is the classic reverse shell. Look at the connection and decide quickly whether you started it yourself.","evidence":{"cmdline":"bash -i","comm":"bash","connection":"10.0.0.5:51234 -> 203.0.113.9:4444 (ESTAB)","cwd":"/var/www/html","exe":"/usr/bin/bash","fd0":"socket:[5678]","fd1":"socket:[5678]","pid":"4242","ppid":"812","user":"www-data"},"baseline_status":"suspicious","active":true,"new":true,"first_seen":"2026-12-22T09:30:00Z","finding_key":"69280b1fff604111273375876ca1d2fe"}
{"schema_version":1,"type":"scan_summary","scan_id":1,"host":"web1","hostname":"web1","status":"ok","started_at":"2026-12-22T09:30:00Z","collected_at":"2026-12-22T09:30:04Z","duration_ms":4000,"root":true,"mode":"deep","collector_errors":[],"findings":{"critical":1,"high":0,"medium":0,"low":0,"info":0},"known_findings":0}
```

### Treat values as hostile

Titles, evidence and host names can contain text an attacker wrote. Control
characters are removed, newlines become spaces and long values are cut (ending
in `…`), so a value cannot break the line format. It can still hold shell or
HTML syntax: never paste it into a command or a page unescaped. Masking
catches common kinds of secrets, not all of them.

### Elastic Common Schema

Driftkey does not produce ECS. If you map the fields yourself: `check_id` fits
`rule.id`, `host` fits `host.name`, and a `technique` without a dot fits
`threat.technique.id` and `.name`. A sub-technique such as `T1059.004` belongs
in `threat.technique.subtechnique.id` and `.name`.

## Shell example

```sh
#!/bin/sh
driftkey scan --group production --format jsonl --fail-on high > scan.jsonl
code=$?

# New, active findings, one line each.
jq -r 'select(.type=="finding" and .active and .new)
       | [.host, .severity, .check_id, .finding_key] | @tsv' scan.jsonl

case $code in
  0) echo "nothing at high or above" ;;
  2) echo "findings at high or above" ;;
  3) echo "some hosts were not scanned"
     jq -r 'select(.status=="failed") | "\(.host): \(.error)"' scan.jsonl ;;
  *) echo "driftkey failed" ;;
esac
exit $code
```

## Cron example

Every hour, keep the events and let cron mail you only when something is wrong.
Cron has no terminal and no SSH agent: use a key that needs no passphrase and is
kept for this purpose, or point `SSH_AUTH_SOCK` at an agent.

```cron
0 * * * * $HOME/.local/bin/driftkey scan --group production --format jsonl --fail-on high >> $HOME/driftkey.jsonl 2>> $HOME/driftkey.err || echo "driftkey exit $?: see $HOME/driftkey.jsonl and driftkey.err"
```

The files grow and hold data from your hosts, so rotate them and keep them
private.

`scan` does not send [alerts](ALERTS.md); only scheduled scans do.
