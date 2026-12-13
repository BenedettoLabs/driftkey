# Driftkey

Agentless, on-demand host triage. Driftkey connects to a machine over SSH, runs
read-only checks for attacker behavior, compares the machine to its known-good
baseline, and explains what changed in plain English.

> **Status:** early development (milestone 2 of 6). Not ready for production use.

## How it works

1. **Connect** over SSH with your existing keys. Nothing is installed on the target.
2. **Collect** facts with a fixed allowlist of read-only commands.
3. **Check** for attacker techniques (mapped to MITRE ATT&CK) and diff against the host's baseline.
4. **Explain** findings with the AI model of your choice: Claude, any OpenAI-compatible API, or a local model.

## Quick start (development)

```sh
make build
./bin/driftkey scan myserver          # any host alias from ~/.ssh/config
./bin/driftkey scan admin@10.0.0.5:22
./bin/driftkey scan myserver --format json   # machine-readable
```

`scan` prints what it collected (processes, sockets, users, cron, systemd units,
SSH keys) and any findings, grouped by severity. It exits 0 even when it finds
something; a non-zero exit means the scan itself failed.

## Checks

| ID | ATT&CK | Severity | What it looks for |
|----|--------|----------|-------------------|
| P1 | T1070.004 | high (medium under /usr, /lib) | process whose program file was deleted |
| P2 | T1105 | high | process running from /tmp, /var/tmp, /dev/shm or a hidden path |
| P3 | T1505.003 | high | shell or download tool started by nginx, apache, php-fpm, a database, java or node |
| P4 | T1036.004 | high | process disguised as a kernel thread (`[kworker/...]` with a real program behind it) |
| P5 | T1059.004 | critical | shell, nc, socat, python or perl with stdin/stdout on a network socket |

### Web interface

```sh
./bin/driftkey ui                     # opens http://127.0.0.1:8765 in your browser
```

The UI lists the hosts in your SSH config, runs scans with one click, shows the findings
at the top of each result, and lets you search, sort and browse each host's
processes as a table or a tree (processes named in a finding are highlighted). It
listens on 127.0.0.1 only, and the link it prints carries a one-time token:
other websites and other users on the network can't reach it.

Driftkey pins each host's SSH key on first contact in
`~/.local/share/driftkey/known_hosts` and refuses to connect if it changes.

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

`lab/lab.sh test` first scans the clean VM and warns about any findings (false
positives), then runs every scenario in `lab/scenarios/` and prints PASS or FAIL
for each. To try one by hand: `lab/lab.sh attack webshell`, `lab/lab.sh scan web`,
`lab/lab.sh cleanup webshell`. `lab/lab.sh scenarios` lists them.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Driftkey is built by Benedetto Labs.
