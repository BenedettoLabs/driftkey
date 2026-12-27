# Driftkey

**Agentless host triage and compromise assessment for Linux and Windows, with AI-assisted explanations.**

Driftkey answers the question "is this server compromised, and what changed?" It connects
to a host over SSH (or WinRM for Windows), runs read-only checks for attacker behavior mapped to MITRE ATT&CK,
compares the host with its own known-good baseline to catch drift, and explains the
findings in plain English using Claude, any OpenAI-compatible API, or a local Ollama model.
Nothing is installed on the target.

```sh
curl -fsSL https://raw.githubusercontent.com/BenedettoLabs/driftkey/main/install.sh | sh
~/.local/bin/driftkey demo   # a recorded break-in to look around in, no server needed
```

![Driftkey's incident page: a guessed password, a shell posing as nginx and a hidden process on two servers, explained in plain English](docs/img/incident.png)

*The demo: scans of two test servers after a staged break-in, with names, addresses and a few details changed. The explanation was written by an AI assistant.*

It is built for incident response, threat hunting and day-to-day blue team work: a solo
admin checking a VPS, a homelab, a small IT team without a security operations center (SOC),
or an analyst who wants a fast live-response first look before a full forensic collection.
Findings are explained in plain English, but deciding what is normal on a host still takes
someone who knows it.

It is a first look, not proof that a host is clean. A host whose kernel or system programs an
attacker controls can lie to any tool that asks it questions.

> **Status:** early release. See [what it has been tested on](docs/COVERAGE.md) and [what it found and missed](docs/RESULTS.md).

**Community edition:** free, for up to 25 hosts. A host counts once you add it or scan it
successfully. `driftkey hosts remove <host>`, or **Remove from Driftkey** on the host's page,
frees its place and deletes its history. If a database holds more than 25 hosts, only the 25
added first are scanned.

## Install

Driftkey is one file and runs on macOS and Linux. This downloads the latest release, checks its
SHA-256 and puts it in `~/.local/bin`, without `sudo` ([read the script](install.sh) first if you like):

```sh
curl -fsSL https://raw.githubusercontent.com/BenedettoLabs/driftkey/main/install.sh | sh
```

On a Mac with Homebrew: `brew install benedettolabs/tap/driftkey`

With Go: `go install github.com/BenedettoLabs/driftkey/cmd/driftkey@latest`

By hand: download the archive for your computer and `checksums.txt` from the
[releases page](https://github.com/BenedettoLabs/driftkey/releases), then

```sh
shasum -a 256 -c checksums.txt --ignore-missing
tar -xzf driftkey_*.tar.gz
sudo install driftkey_*/driftkey /usr/local/bin/
```

The macOS builds are not signed by Apple, so macOS blocks one downloaded with a browser until you
allow it under System Settings → Privacy & Security. The other ways are not affected.

`driftkey demo` shows a recorded break-in on two test servers. It connects to nothing and is gone
when you stop it.

Then `driftkey ui` opens the dashboard, and `driftkey scan myserver` scans a host from your
SSH config.

### What Driftkey is, and isn't

- **It is** a single binary for on-demand host triage: process, network, persistence and
  account checks, per-host baselines with drift detection, a review (triage) workflow, a
  local web dashboard, and an AI analyst that explains results and suggests answers.
- **It is not** a SIEM, an EDR or a full SOC. It doesn't collect logs, run continuously
  or block anything. Think of it as the host-investigation piece of a "SOC in a box":
  you can run it alongside tools like Wazuh, osquery or Velociraptor, or on its own where
  those would be too much to deploy.
- **The AI advises, it doesn't decide.** Findings come from deterministic checks; the
  model only explains and suggests. Scans are read-only, and nothing changes on a host
  without a human.

## How it works

1. **Connect** over SSH with your existing keys, or to Windows over [SSH or WinRM](docs/WINDOWS.md).
   Nothing is installed on the target.
   Driftkey can also scan [the Linux computer it runs on, or a server it cannot
   reach](#this-computer-and-servers-you-cannot-reach).
2. **Collect** facts with a fixed allowlist of read-only commands.
3. **Check** for attacker techniques (mapped to MITRE ATT&CK) and diff against the host's baseline.
4. **Explain** findings with the AI model of your choice: Claude, any OpenAI-compatible API, or a local model.

## Build from source

You need the Go version named in `go.mod`, or newer.

```sh
make build
./bin/driftkey scan myserver          # any host alias from ~/.ssh/config
./bin/driftkey scan admin@10.0.0.5:22
./bin/driftkey scan myserver --format json   # machine-readable
```

`scan` keeps its results in a local database (see [Baselines](#baselines-and-triage)).
It prints what it collected (processes, sockets, users, cron, systemd units,
SSH keys) and any findings, grouped by severity. What came with software installed since the
last scan is listed together at the end, by package.
`--no-memory` skips the process memory checks, `--no-packages` the comparison of installed
programs with their packages, and `--no-suid` the search for set-user-id programs, which is the
slowest step on a big disk (`scan.memory_checks`, `scan.package_check` and `scan.suid_search`
in the config file and the switches under Settings, Scans in the dashboard do the same, for scheduled
scans too). A flag wins over both, and `--no-suid=false` runs a step that is turned off there. A scan that skipped something says so.
It exits 0 when there
are no findings, 2 when it reports findings, and 1 when the scan itself failed.
For several hosts, `--group`, `--fail-on` and one JSON line per finding, see
[docs/AUTOMATION.md](docs/AUTOMATION.md).

## Checks

| ID | ATT&CK | Severity | What it looks for |
|----|--------|----------|-------------------|
| P1 | T1070.004 | high (medium under /usr, /lib; if a newer file is at the path, as after an update or deploy: low under /usr, /lib, else medium) | process whose program file was deleted |
| P2 | T1105 | high (medium for AppImage and `go run` folders and `~/.local/bin`; low in tool folders such as `.nvm`, `.venv`, `.cache/puppeteer`; for a script also medium anywhere in `~/.local`, for the names rpm and Jenkins use in temporary folders, and when it was started with a relative path from such a folder, and low in `node_modules/.bin` and similar) | process running from /tmp, /var/tmp, /dev/shm, /run/user or a hidden path, or a shell or interpreter (Python, Perl, Ruby, PHP, Node, Lua, Tcl) running a script from there |
| P3 | T1505.003 | high for a download or network tool, an interactive shell, or a command that looks around or downloads; medium for a plain shell command from a web or database server; low from java or node | shell or download tool started by nginx, apache, php-fpm, a database, java or node |
| P4 | T1036.004 | high | process disguised as a kernel thread (`[kworker/...]` with a real program behind it) |
| P5 | T1059.004 | critical (low for a Python or Perl script that a systemd socket unit starts to answer each connection) | shell, nc, socat, python or perl with stdin/stdout on a network socket (not a local one) |
| N1 | T1571 | medium (high if the program runs from /tmp, /dev/shm, /var/tmp or was deleted) | new listening port compared with the baseline |
| S1 | T1053.003, T1053.002 for at | high (medium for a changed script that has no risky line) | new cron entry, a new or changed script in a cron folder (`/etc/cron.hourly` to `cron.monthly`, `/etc/periodic`), or an `at` job |
| S2 | T1543.002 | high under /etc/systemd/system or a user directory, for generators and for risky commands, else medium; a changed packaged unit is low (medium if it now runs something from an unusual folder); a new drop-in that runs nothing is low | new or changed systemd unit, socket, path unit, drop-in or generator, by the commands in its `Exec` lines |
| S3 | T1098.004 | high | new SSH authorized key |
| A1 | T1136.001 | high (critical for uid 0) | new local account |
| X1 | T1036 | low | program running that was never seen on this host |
| S4 | T1546.004 | medium (high for risky lines) | new or changed shell startup file, including `~/.bash_aliases` and `~/.bash_logout`; the unchanged copies a new account gets from `/etc/skel` are left out |
| A2 | T1548.003 | high | new or changed sudo rules |
| S7 | T1556.003, T1098.004, T1546, T1547.006 | medium; high for a risky line, for a new line in PAM or SSH settings that runs a program or widens who may log in, and for a new `install` or `remove` line in `/etc/modprobe.d` that runs something other than the usual module tools | new or changed file the system runs or obeys by itself: PAM rules, SSH server settings, udev rules that run a program, login message scripts, apt hooks, dnf and yum transaction actions, the SSH login scripts `/etc/ssh/sshrc` and `~/.ssh/rc`, kernel module settings (`/etc/modules-load.d`, `/etc/modprobe.d`), the startup files that new accounts get (`/etc/skel`) |
| S5 | T1574.006 | critical | any library in `/etc/ld.so.preload` |
| S6 | T1547.006 | medium (high if unsigned or out of tree) | new kernel module |
| S8 | T1554 | critical for programs and libraries that guard logins or show what runs (`sshd`, `sudo`, PAM modules, `ps`, libc); high for others; medium when dpkg was told to use another file, and for more than ten at once, except scripts and what services run now | installed program, shared library or PAM module whose content differs from the hash in the host's dpkg, rpm or apk records |
| S9 | T1036.005 | medium; high for a login module (PAM), a hidden name, or the name of a program like `sshd`; high or critical when a packaged command now leads to such a file | program in the system's `bin` or `sbin` folders, or PAM module, that no package installed |
| S10 | T1222.002 | medium; high when something else about the file is wrong (it runs something from a temporary folder, no package installed it or its content differs from the package, a second account has root's rights) and for programs in temporary folders; low for account files and SSH server settings, which people lock on purpose | files locked with `chattr +i` or `+a` where an intruder would keep a way back in: scheduled jobs, services and init scripts, SSH keys and settings, sudo and PAM rules, `/etc/ld.so.preload`, startup files, account files, temporary folders |
| S11 | T1014 | critical for a loaded module that `/proc/modules` leaves out; high for one that `/sys/module` leaves out; medium when the kernel is marked for a module from outside that is not listed (high together with a hidden process) | kernel module that hides itself: the places where the kernel names its modules (`/proc/modules`, `/sys/module`, `/proc/kallsyms`) differ, twice, a second apart |
| A3 | T1548.001 | high | set-user-id program in a temporary, home or hidden folder, or a new one anywhere |
| P6 | T1055.008 | high on sshd, sudo and similar; medium; low for gdb and strace | process with a debugger attached |
| P7 | T1055.001 | high (medium or low for runtimes, venvs and deploys) | process with a library loaded from a deleted file, a temporary or hidden folder, or memory |
| P8 | T1574.006 | high (low for jemalloc and similar) | process started with `LD_PRELOAD` or `LD_AUDIT` in its own environment |
| P9 | T1564, T1564.013 | critical | process hidden by a mount over its `/proc` entry, or in a cgroup but missing from the `/proc` listing (needs root and the host's PID namespace; a kernel rootkit that also blocks opening it by number is not detected) |
| P10 | T1040, T1205.002 | critical when the filter waits for a number the BPFDoor backdoor uses; high for a program or script in a temporary or hidden folder, one whose file was deleted, or one in a system folder that is not what its package installed; medium for other programs outside the system folders, those no package installed, scripts, and a socket no process seems to hold; low for other installed software, containers, programs that only ping, and tools such as tcpdump | process with a packet or raw socket that gets a copy of traffic meant for other programs. Known network programs in their usual places (DHCP clients, systemd-networkd, NetworkManager, keepalived, suricata, ping and similar) are not reported |
| P11 | T1055 | high for a program that never makes code itself (such as `sshd`, `cron`, `sudo`, a shell or systemd's own) and for a process that runs none of its own program file; medium for other programs, and nothing for language runtimes, browsers and programs with a known code generator loaded | code in a process's memory that comes from no file: put there by an intruder, or a program whose content was replaced after it started |
| L1 | T1110 | critical when at least 10 were for the account that got in, and either 20 or more over 3 or more names, or 50 or more from a public address; high; medium for fewer than 20 on one name, for the same few again and again, and from a private address that was mostly trying other accounts | SSH login with a password after at least 10 wrong ones from the same address (last 7 days of the log) |
| L2 | T1070.002, T1070.003, T1562.001 | high for a log or the systemd journal; medium for shell history, `auditd`, `rsyslog` and `syslog-ng` | shell history or a system log that is a link to `/dev/null`, or a logging service that is masked, or stopped though it should run |
| L3 | T1070.002 | high for an open SSH session missing from the records; medium when the records from its time are gone altogether, or are overwritten with zeros | login records that were erased: someone is logged in over SSH and `/var/log/wtmp` has no trace of it, or records in it hold only zeros |
| K1 | T1611 | high for a shell, a network tool or a program from an unusual place; else medium | Kubernetes pod whose process works in the host's own file system, so it left its container |
| K2 | T1610 | high when it can write the host's disk, reach the container runtime, or is privileged and sees the host's processes; else medium | new container with power over its node, or one that gained more |
| K3 | T1610 | high when new or when it gains power over the host; medium when changed; low when an update of k3s or RKE2 changed its own file | pod that the node starts by itself, from a file in `/etc/kubernetes/manifests` or the manifests folders of k3s, RKE2 and k0s |
| K4 | T1133 | high when it lets anyone run commands; medium for the read-only port | kubelet that answers without a login |
| K5 | T1552.001 | medium | cluster credentials that every account on the host can read |
| K6 | T1554 | medium | new or changed container network (CNI) plugins or settings |

On a Windows host these run instead. New or changed tasks, services, drivers, logon entries,
accounts, administrators, SSH keys, ports and programs are reported as S1, S2, S6, S4, A1, S3, N1 and X1.

| Check | Technique | Severity | What it finds |
| --- | --- | --- | --- |
| W1 | T1204.002 | high; medium when signed | program running from a temporary, public or similar folder |
| W2 | T1036.005 | critical; high for a real Windows file | program with the name of a part of Windows, or nearly, in the wrong folder |
| W3 | T1505.003, T1059 | high; medium for Java, Node and PHP | web server, database or Office program that started a command program |
| W4 | T1059.001 | high; medium when only encoded | PowerShell command that downloads and runs code, opens a connection, turns off protection or is encoded |
| W5 | T1546.003 | critical; high when nothing triggers it | WMI event subscription that runs a command or script |
| W6 | T1053.005 | high; medium when disabled, only encoded, or signed | scheduled task with a suspicious command |
| W7 | T1543.003 | high; medium when disabled, only encoded, or signed | service with a suspicious command, or a library without a valid signature |
| W8 | T1547.001 | high; medium when signed, only encoded, or a batch file | suspicious command or script that starts at logon |
| W9 | T1547.004, T1546.008, T1546.010, T1546.012 | critical for programs of the logon screen; else high | logon shell or other program replaced, library loaded into every program |
| W10 | T1562.001 | high | Microsoft Defender off, or told to skip a whole drive, a wide folder or a kind of program |
| W11 | T1070.001 | high; medium after 30 days | event log erased |
| W12 | T1110 | critical for an administrator over remote desktop; high; medium inside your network | logon after 10 or more wrong passwords in an hour from the same address |
| W13 | T1014 | high | running driver without a valid signature, or from an odd folder |
| W14 | T1059 | high; medium for PowerShell inside your network | command program with a network connection of its own |

L1, L2, L3, P1-P11, S5, S8, S9, S10, S11 and A3's folder rule look at one scan. N1, S1-S4, S6, S7, A1, A2, X1 and new
set-user-id programs compare the scan with the host's baseline, so they only appear once a
baseline exists.

The K checks look at a Kubernetes **node**, over the same SSH connection; they do not talk to the
cluster. K2, K3 and K6 compare with the baseline too. On a node, processes are shown with their pod,
workload and image, and pods that come and go are not reported as changes. See
[COVERAGE.md](docs/COVERAGE.md#kubernetes-nodes) for what this misses.

### Baselines and triage

Driftkey remembers each host (by the name you scan it with) in a SQLite database,
`~/.local/share/driftkey/driftkey.db` (`store.path` in the config, or `--store` /
`DRIFTKEY_STORE`; the directory is private to you). It holds scans, collected facts, findings
and the baseline. Facts older than `store.retention` (default 90d) are deleted; scan
summaries and findings are kept.

1. **Deep first scan.** The first scan of a host has no baseline, so everything it sees
   (listening ports, accounts, cron jobs, systemd units, SSH keys, running programs and its
   findings) becomes the baseline. Ordinary, low-risk items are accepted automatically so you
   don't have to approve hundreds of things. Findings, and listeners or programs running from
   temporary or deleted files, wait for review as `pending`; high and critical findings start
   as `suspicious`. Add `--review-all` to review every item yourself instead.
2. **Triage** (the dashboard calls this Baseline). `driftkey triage <host>` asks, in plain English, whether each pending item is
   expected: yes, no (suspicious), skip, or accept all remaining of that kind. What came with
   installed software is asked about once, by package, before the rest. Decisions are
   saved as you go. `--list` prints what is pending; `--accept-all` accepts everything
   except high-risk items (high and critical findings, and anything flagged suspicious),
   which you must answer one by one. `--suspicious` goes through what is held as suspicious,
   also what you marked yourself, for when it turns out to be expected.
3. **Normal scans.** Once a host has accepted items, later scans are compared with the
   baseline. New items raise N1, S1-S3, A1 or X1 and wait for review; high-risk ones (a new
   cron job, account, SSH key or system service) start `suspicious` and are reported on every
   scan until you mark them normal (on the dashboard or with `driftkey triage --suspicious
   <host>`) or they are gone. Undecided items that disappear leave the review list. Items you
   marked suspicious keep being reported. Findings you accepted are shown apart as
   "Known/accepted" and are not counted. Accepted items that disappeared are listed as
   removed (informational) and leave the baseline.

```sh
driftkey scan myserver              # deep first scan
driftkey triage myserver            # answer the questions
driftkey scan myserver              # now compared with the baseline
driftkey baseline accept myserver   # after a change you made on purpose
driftkey baseline show myserver     # items per kind and status
driftkey hosts                      # last scan, active findings, items to review
```

`baseline accept` leaves out items held as suspicious and high or critical alerts, and says
how many it left. Decide those one by one with `driftkey triage <host>`;
`driftkey baseline show <host>` lists every item and its status.

`--format json` keeps its keys (`host`, `collected_at`, `counts`, `errors`, `findings`) and
adds `mode`, `scan_id`, `baseline`, `items_added`, `removed` and `known_findings`.
`findings` holds the active ones.

### This computer and servers you cannot reach

```sh
sudo "$(command -v driftkey)" scan --local    # the Linux computer Driftkey runs on
driftkey collect-script > collect.sh          # for a server Driftkey cannot reach:
sudo sh collect.sh                            #   run it there, bring back the one file it writes
driftkey import driftkey-web01-20270102-1a2b3c4d.gz
```

Both run the same fixed, read-only commands and the same checks as a scan over SSH, and keep a
baseline. The dashboard has them under **Hosts**, **Add hosts**.

This computer is listed as `this-computer`. With `sudo`, Driftkey uses root's settings and database;
to keep your own, run `sudo -v` first and then `driftkey scan --local`. If an SSH host of yours is
called `this-computer`, Driftkey refuses the name instead of guessing which one you mean. A tool that
runs on a hacked computer is easier to fool than one looking from outside: if you suspect a break-in,
scan it over SSH from another computer too.

An imported host is listed as `file:<name>`. It cannot be rescanned, scheduled or given follow-up
checks; import a newer file instead. See [docs/OFFLINE.md](docs/OFFLINE.md).

### Web interface

```sh
./bin/driftkey ui                     # opens http://127.0.0.1:8765 in your browser
```

Screens are reached from the top bar (the address keeps your place, so a reload stays where you
were). **Settings**, at the top right, holds the light or dark theme, which AI you use (including the
built-in model), where notifications go, whether secrets are masked, what your assistant saves,
which of the slow scan steps run and how long scan data is kept. What you save there is kept in the database, overrides the config
file, and applies to the command line and your assistant too. API keys are never typed into it:
you name the environment variable that holds one.

- **Hosts**: your SSH config hosts and every host you have scanned, with the last scan time, the
  active findings (colored by worst severity) and a "Needs review" badge. Scan or open a host to see
  its scan history; past scans are stored in the database and open as they were.
- **Scan results**: findings with a New / Suspicious / Known badge, the scan mode (deep or normal),
  the baseline counts, what disappeared since the baseline, and the processes as a table or a tree.
- **Incidents**: the place to start. Read what happened, run checks, work the
  response checklist, then close it as resolved or a false alarm.
  "This is normal" and a false alarm accept only what the page showed: if a scan changed any
  of it since (or, for a false alarm, added to it), nothing is accepted and the page says why.
- **Alerts**: detections that are not part of an incident.
- **Baseline**: after a host's first (deep) scan, go through what is on the machine in plain English
  and mark each item "This is normal" or "Suspicious". "Mark all normal" never touches high or
  critical findings or items the scan already flagged; those need an individual click.

It listens on 127.0.0.1 only, and the link it prints carries a one-time token: other websites and
other users on the network can't reach it. The page uses no external resources and no build step.

The UI uses the same database, so its scan history survives restarts. Its local API serves
`GET /api/hosts` (SSH config hosts under `hosts`, scanned hosts under `known`),
`GET /api/hosts/{target}/scans` (history), `GET /api/hosts/{target}/baseline?status=review`
and `POST /api/hosts/{target}/baseline/decisions` (all or none are applied).

Driftkey pins each host's SSH key on first contact in
`~/.local/share/driftkey/known_hosts` and refuses to connect if it changes. The first time, the
command line and the dashboard show the key's fingerprint and ask. Scripts can pass
`scan --accept-new-host-keys`.

**Adding hosts.** On the Hosts page you can add one host, import a list (plain,
CSV or an Ansible inventory), or keep using your SSH config. Hosts can be
reached through jump hosts (`ProxyJump` works too), and **Test** shows whether
login and root or administrator access work before you scan. The web interface asks before it
trusts a new host key.

To prepare a target, create a key for Driftkey and run the generated script on
the host. It adds a key-only `driftkey` user. With `--locked` (recommended), that user can run one
program as root, `/usr/local/sbin/driftkey-read`, which runs Driftkey's own read-only scripts and
refuses everything else. Whoever steals the key can read what a scan reads, but cannot change the
host. Two things to know: the "start of a text file" check is not available, and after updating
Driftkey you make the script again and run it on each host (until then, scans leave out the parts
that changed and say so).

Without `--locked`, the user may run any command as root without a password (`NOPASSWD` sudo).
Driftkey itself still only runs read-only commands, but whoever holds the key can do anything on
the host, so protect it as you would a root password.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/driftkey_ed25519
ssh-add ~/.ssh/driftkey_ed25519
driftkey setup --locked --from <this computer's IP> > setup-target.sh
ssh admin@server sudo sh < setup-target.sh
```

**What each host is for.** With an AI model set up, a host's first scan also
gets a short description: its purpose, what it offers to the network, who gets
in and anything odd for that role. You can correct it, and later explanations
use your words. It is advice from data the host supplied, not a clean bill of
health.

**Alerts.** Scheduled scans can send new findings by email, Slack, Teams or
webhook, and `driftkey watch` runs them without a browser. See
[docs/ALERTS.md](docs/ALERTS.md).

**Many hosts.** Identical alerts on different hosts share one row and can be
decided together. On the Hosts page you can put hosts into groups and schedule
scans of one host, a group or every scanned host, hourly to weekly, with an
optional AI explanation when something new appears. Schedules run while the web
interface is running, and only scan hosts you have already scanned once by hand.

**Supported systems.** Linux: tested on Ubuntu, Rocky, Fedora, openSUSE, Alpine and Debian (mostly
arm64). Windows: tested on Server 2022 and 2025 and Windows 11; see [Windows hosts](docs/WINDOWS.md) for
how to connect. See the
[coverage matrix](docs/COVERAGE.md) for other distributions and known gaps.

### Briefing

"What needs my attention?" The dashboard's start page opens with it, and in a terminal:

```sh
driftkey briefing                 # --since 7d, --no-ai, --json, --mark-read
```

It lists what is new on every host since the last briefing you marked as read (24 hours before
the first one), most urgent first: incidents, serious alerts, hosts that cannot be scanned, new
gaps in what scans see, and items to review. Driftkey works out the list and its order, so it
needs no AI. The AI, or your own assistant with `get_briefing` and `save_briefing`, can add a
short summary on top. A sentence that names something not in the list is left out.

### Incidents across hosts

`driftkey incidents` (and the dashboard's **Incidents** page) links alerts and unreviewed
changes that share a clue: the same SSH key, file hash, remote address, program or account,
and then adds other alerts that turned up on the same host at about the same time. Without
a shared clue, only a critical alert and another serious one on the same host, within a day of
each other or both on its first scan, make an incident. One attacker's key on three hosts
and the reverse shell started on one of them an hour later become one incident with a
timeline. Driftkey does the linking itself, without AI. It leaves out what was already on a
host at its first scan unless it is serious, and a change that appears on most of a fleet of
10 or more hosts at once (usually a planned rollout) is listed instead of linked.
Each incident also lists the **SSH logins around that time**: who logged in between the last scan
that did not see it and the first that did, from the host's own log. Logins stand out when they
came after many wrong passwords, used a key or an address that is part of the incident, or were
the first from their address in the log. The report, the AI story and `get_incident` have them
too, and a sweep for an address, account or key also searches the logins. Driftkey stores account
names, addresses and key fingerprints of logins with each scan for this.

With AI set up, `driftkey incidents --story <id>` or **Tell the story with AI** explains what
most likely happened, how it spread and what to check first.
`driftkey incidents --report <id> > report.md` (or **Download report draft**) writes a draft
incident report in Markdown to complete and share: summary, affected hosts, timeline,
defanged indicators, next steps, open questions and evidence, with secrets masked.

`driftkey incidents --html <id>` or `--html-host <target>` (or **Download report (HTML)**)
writes one page to read, print or send to someone who does not have Driftkey: a verdict that
claims no more than Driftkey knows, the hosts, the AI story if there is one (marked as advice),
timeline, findings with ATT&CK techniques, what to do, follow-up checks, indicators, and what
was not checked. It has no scripts, links or images. The masking, `--full` and `-o` rules of
the export below apply; the dashboard's download is always masked.

`driftkey incidents --export <id>` (or **Download case**) writes one zip to hand to another
team or attach to a ticket: the report (Markdown and HTML), the incident as JSON, the output of each follow-up
check, the stored facts of the involved hosts, `indicators.csv` (which `driftkey sweep
--file` reads), an ATT&CK Navigator layer and `SHA256SUMS`. Passwords, tokens and keys are
masked, by pattern, unless you add `--full` (or choose the full download). A closed incident
keeps only its saved report and summary, so its zip holds less and says so.

An attack on a single host often shares no clue, so no incident is listed. You can still hand
that host on: `driftkey incidents --export-host <target>` (or **Download case** on the host's
page) writes the same kind of zip with the host's current alerts and unreviewed changes.
Driftkey has not linked these to each other, so some may be unrelated. The same `--full`,
`-o` and masking rules apply. Over MCP, `case_indicators` takes a host instead of an incident.

### Follow-up checks

To look closer at a host's alerts or an incident, use **Look closer** in the dashboard or
`driftkey investigate <host>` (`--incident <id>` for an incident). Driftkey suggests a few
read-only checks, such as who started a process, whether a package owns a program, a file's
hash, or who logged in with a new key. The AI picks them, or fixed rules do without AI.
You see each exact command and approve it before anything runs. The AI then reads the
results, says what they seem to show, and may suggest a further round (three at most). That is
advice, and it can be wrong: the decision stays with you.

The checks come from a fixed catalog (`internal/transport/followup.go`). A check can only
name a file, process, account or service that a scan saw on that host, or that an earlier
result revealed, so text an attacker plants cannot steer it elsewhere. Files that hold
secrets (private keys, shadow, cloud credentials) are never read, and links are not followed.
Every command and its output is saved with the investigation.

### Questions on an incident or a host

An incident and a host's page each have a question box: "Could this be our backup job?" The AI
answers from the records of that incident or host only and shows which ones it used. If a
read-only follow-up check would settle it, you can propose it from there, and it waits for your
approval like any other. Your own assistant does the same with `get_case_records`,
`save_case_answer` and `propose_checks`. The answer can be wrong, and a job called "backup" is
not proof of one. A small model on your own computer often gets these wrong: in our test with
made-up cases (`lab/assist`), llama3.1 8B answered 12 of 20 correctly, and only 2 of the 5 it had
not been tuned on. We have not measured other models. Go by the records shown.

### Ask your fleet

Ask about every scanned host in plain words. There are two ways, and every question and
answer lands on the dashboard's **Assistant** page, grouped by topic:

- **Built-in AI** (an API key, or a model you run yourself such as Ollama): ask in the
  Assistant page's question box, or with `driftkey ask "which hosts listen on port 4444?"`.
  Follow-up questions in a topic get the earlier answers as context.
- **Your own AI assistant** through MCP (see below).

For a search without any AI, open **Search without AI** on the Assistant page and pick what
to find from the menus.

With the built-in AI, the AI turns the question into a
structured search of what Driftkey already recorded (ports, accounts, scheduled jobs,
services, SSH keys, startup files, programs seen running and open alerts), Driftkey runs
it, and the AI answers from the results. Nothing runs on a host. You see how the question
was read and exactly what was searched, with every row found.

Some questions it handles: "what accounts were added this week?", "which hosts do not run
auditd?", "which SSH keys are waiting for review?", "show high and critical alerts",
"jobs in /etc/cron.d". "New" means added after Driftkey's first scan of a host. Without
AI, pass the search as JSON:
`driftkey ask --query '{"kind":"user","since_days":7}'` (`driftkey ask --help` lists the fields).

### Sweep for indicators

Paste the indicators from an alert or a report and see which scanned hosts have ever shown
them. The sweep reads the scans Driftkey already stored; nothing runs on a host.

```sh
driftkey sweep 203.0.113[.]7 /tmp/.x xmrig
driftkey sweep --file iocs.txt --csv > sweep.csv     # or --json; --file - reads standard input
```

On the dashboard, open **Sweep for indicators** on the Assistant page. An assistant connected
over MCP has the same search as `sweep_indicators`.

- **What it takes**: IPv4 and IPv6 addresses and ranges, SHA-256 hashes, SSH key fingerprints
  (`SHA256:...`), full paths, and process, account, service and module names. Separate them
  with spaces, commas or new lines, at most 200 at a time (a path cannot hold a space).
  `hxxp`, `[.]`, `(.)` and `[:]` are undone, and the address is taken from a URL or host:port.
  Domain names and MD5 or SHA-1 hashes are not recorded, and are listed as not searched.
- **Where it looks**: network connections and listening ports, running programs and their
  command lines, scheduled jobs, services, startup files, programs that run with their owner's
  rights, SSH keys, accounts, kernel modules, process memory findings and each host's baseline.
  Only whole values match: `1.2.3.4` does not match `11.2.3.45`, and `ssh` does not match `sshd`.
  File hashes are recorded only for startup files and sudo rules, not for every program.
- **What you get**: for each indicator, the hosts, where it was seen, the first and last scan
  that had it, and whether the latest scan did, plus what was searched and what could not be.
  A miss reads "not seen in stored scans". It does not mean a host is clean.
- **How far back**: scan details older than `store.retention` (90 days unless changed) are
  deleted. After that, only what is still in a host's baseline can be found, marked
  "baseline record only".
- **In scripts**: the exit code is 0 when the sweep ran, whatever it found. With
  `--fail-on-match` it is 3 if anything was seen. It is 1 if nothing could be searched.

### Hunt for a threat report

Paste a threat report or advisory and ask: is any of this on my hosts? Open **Hunt for a
threat report** on the Assistant page, or run:

```sh
driftkey hunt --file report.txt     # --file - reads standard input; --no-ai, --json, --fail-on-match
```

Driftkey looks for the addresses, SHA-256 hashes, SSH key fingerprints, paths and file names
in the text, as a sweep does. With AI (built in, or your own assistant with `hunt_report`), the
behaviour the report describes also becomes searches of the stored scans. You see each search,
why it was chosen, and its result: **seen**, **not seen in stored scans**, **not checked** (the
records cannot show it, or the AI gave no usable search), or **inconclusive** (most of your hosts
are alike in it, or it fits only what was there at the first scan or is marked as normal). Names
the AI adds must be in the report, word for word. Nothing runs on a host and no address in the
report is contacted. The report is kept in Driftkey's activity log.

### Connect any AI assistant (MCP)

`driftkey mcp` serves Driftkey's records to any AI assistant that supports the Model
Context Protocol, whatever model it runs: desktop chat apps, code editors, or local-model
front ends. Run `driftkey mcp --setup` for the settings to paste into your client.

- Most clients start the program themselves (stdin and stdout).
- Clients that connect to a URL can use `driftkey mcp --http 127.0.0.1:8767`. It listens
  on this computer only, and every request needs the token from the token file.

The tools only read: `fleet_overview`, `get_briefing`, `list_hosts`, `get_host`, `search_fleet` (the same
structured search the built-in AI uses), `sweep_indicators`, `get_threat_report`, `hunt_report`, `list_incidents`, `get_incident`, `get_case_records`,
`incident_report`, `case_indicators`, `available_checks` and `get_check_results`. Nothing runs on a host and nothing changes.

An assistant can also **propose** follow-up checks with `propose_checks` (for example,
details of a suspicious process, or an account's recent logins). It cannot run them: they
wait on the host's or incident's page in the dashboard, credited to the assistant, until
you tick the ones you want and press Run. Only checks from Driftkey's read-only catalog,
with arguments Driftkey saw on that host, are kept. The Assistant page links to them.
Wherever the dashboard offers its own AI (incident stories, follow-up checks, a host's
profile, scan triage and the question box), it also offers a prompt to copy into your
assistant. After checks run, the assistant reads the results with `get_check_results`.
It can post everything the built-in AI would show, to the same place and credited to it:
incident stories (`save_incident_story`), verdicts on check results (`save_check_review`),
host descriptions (`save_host_profile`), triage hints (`save_triage`), what a hunt found
(`save_hunt_summary`), the briefing's summary (`save_briefing`) and answers to questions on an
incident or host (`save_case_answer`). Hints decide nothing.

The dashboard's **AI in Driftkey** setting (top right) picks what you see: the built-in
AI, your own assistant, or both. With your own assistant chosen, Driftkey does not call
the configured model from the dashboard, from schedules or after a scan. Commands that
ask for AI by name, such as `driftkey ask`, still use it.

If you update Driftkey while an assistant's app is running, the app keeps the old version
until it is restarted. Driftkey notices: the assistant is told to ask you to restart the
app, and the Assistant page shows a notice. With `ai.redact: true`, passwords, tokens and keys are
masked in everything sent to the assistant.

Every call is saved with who made it and which app. The dashboard's **Assistant** page
groups them by topic: each question the person asked, the answer the assistant saved with
`save_answer`, and the lookups it made, folded away. Assistants are asked to label calls
with the question and a topic title; unlabeled calls are grouped by connection and time.

An MCP server only sees the tool calls an assistant makes, not the conversation, so a
follow-up answered from earlier lookups would leave no trace. By default
(`mcp.save_answers: auto`) assistants are asked to save every answer that uses Driftkey's
data, follow-ups included. You can also say "save this to Driftkey" at any time: the
assistant posts the exchanges it has not saved yet, in order. With
`mcp.save_answers: on_request`, answers are saved only when you ask. What is saved is the
assistant's short summary of its answer, not the chat word for word.

## AI triage

Driftkey can ask an AI model to explain a scan in plain English and suggest an answer for
each item waiting for review. Run `driftkey init` to pick one and test it:

- **Ollama** on your own computer: free and private (`ollama pull llama3.1:8b`). Small local
  models are fine for a first look but can be vague or get details wrong; treat their advice
  loosely. Driftkey uses Ollama's own API with a 16k-token context window (about 2 GB more
  memory than the default) and leaves out the least important items if a scan is too big for it.
- **Claude**: sign in with `ant auth login`, or set `ANTHROPIC_API_KEY`.
- **OpenAI** or any OpenAI-compatible server (LM Studio, vLLM, OpenRouter...).

After that, `driftkey scan` adds an AI section to its output, `driftkey explain <host>` asks again,
`driftkey triage` shows the AI's suggestion next to each question, and the dashboard has an
**Explain with AI** button. `--no-ai` skips it. Keys are never written to the config: it names the
environment variable that holds the key.

The AI only advises. Findings always come from Driftkey's own checks, nothing is accepted for
you, and everything collected from a host is sent as untrusted data (an attacker can write text
into process names or cron jobs). With `ai.redact: true` (the default), passwords, tokens and
private keys are masked before anything leaves your machine.

## Test lab (macOS)

The lab runs Ubuntu target VMs on your Mac with [Lima](https://lima-vm.io/):

```sh
brew install go lima
lab/lab.sh up          # create and provision lab-web and lab-db
lab/lab.sh scan web    # build driftkey and scan the web VM
lab/lab.sh test        # plant each attack scenario, scan, check it was detected, clean up
lab/lab.sh ui          # open the web UI with lab-web and lab-db listed
lab/lab.sh destroy     # remove the lab VMs
```

`lab/lab.sh test` uses a temporary database. It scans the clean VM (a deep first scan) and
warns about any P findings (false positives), accepts that scan as the baseline, then runs
every scenario in `lab/scenarios/` and prints PASS or FAIL for each, or SKIP for one the VM cannot run. To try one by hand: `lab/lab.sh attack webshell`, `lab/lab.sh scan web`,
`lab/lab.sh cleanup webshell`. `lab/lab.sh scenarios` lists them.
`lab/lab.sh ways web` plants every attack at once and checks that a scan over SSH, one on the VM
itself and an imported file agree.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Driftkey is built by BenedettoLabs.
