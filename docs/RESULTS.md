# Test results

What Driftkey 0.4.0 found, and what it did not, on test servers we attacked ourselves.
Measured on 2026-12-26 and 2026-12-27. What it is written to handle, and its known gaps, are in [COVERAGE.md](COVERAGE.md).

**Read this first.** We wrote both the attacks and the checks, so these numbers show that each check works
on each system. They do not say how many real attackers Driftkey would catch. The attacks are harmless
stand-ins on small virtual machines (arm64), one at a time.

## Attacks on a host Driftkey already knows

Each host was scanned clean and accepted as normal. Then each attack was planted, scanned and removed.

| System | Attacks found | Not run there |
|---|---|---|
| Ubuntu 26.04 | 33 of 33 | 4 Kubernetes attacks |
| Rocky Linux 9.9 | 33 of 33 | 4 Kubernetes attacks |
| Debian 12 | 32 of 32 | 4 Kubernetes attacks, 1 that needs the `crontab` command |
| Alpine 3.24 | 31 of 31 | 4 Kubernetes attacks, 1 that needs systemd, 1 whose stand-in cannot be made there |

A scan over SSH, a scan on the host itself (as a user and as root) and an imported file were compared on
each system, clean and with all attacks planted. They gave the same findings.

## A host that was hacked before the first scan

This is the hard case: Driftkey has nothing to compare with. Each attack was planted on Ubuntu 26.04 before a
first scan.

| First scan said | Attacks |
|---|---|
| High or critical alert | 23 of 33 |
| Medium or low alert | 3 |
| No alert, only an entry to review | 6 |
| Could not be judged | 1 |

The six without an alert: a job in a user's crontab, a script in `/etc/cron.hourly`, a new service with an
account and an SSH key, an extra command added to a normal service, a sudo rule, and a new kernel module. The
stand-ins run nothing suspicious, and ordinary servers are full of such things. They are listed for review, so
**on a host you suspect, go through that list and do not stop at the alerts.** The one we could not judge is a guessed
password: that server already had such logins from earlier tests, and Driftkey reported those.

## Windows

On GitHub's test machines, over SSH, one attack at a time after a clean scan was accepted as normal:

| System | Attacks found | Not judged |
|---|---|---|
| Windows Server 2022 | 20 of 20 | |
| Windows Server 2025 | 20 of 20 | |
| Windows 11 (arm64) | 19 of 19 | 1: the change to the logon screen was gone before the scan, most likely undone by Microsoft Defender |

Each run also scanned the clean machine twice more. Over many runs we saw three wrong alerts, and fixed all three: a high one that
Defender was off, while its service restarted, and low ones about Windows Update's own task and Defender's updates. The last run
raised none. One can still come back: when an update of Defender ends during a scan, its program is gone before Driftkey
can check who signed it, and that raises a low alert. Expect others on computers with more programs. The first scans raised four or five alerts. All
described how these machines are set up: exceptions in Defender for whole drives, erased logs, a program that runs
from a temporary folder and, on the servers, Defender turned off.

With Defender fully on, scans over SSH and WinRM and the collection script worked on all three. While Defender also
watched a helper program of GitHub's own, GitHub lost contact with the Windows 11 machine in 3 of 9 runs. Defender takes
that helper for harmful once a scan reads it. With that one file left out, none of 5 were lost. That points to the helper
and not to Driftkey, but a lost machine leaves no log to prove it.

The steps that Driftkey suggests against each finding were run for real, and removed what was planted, except where they
leave the last step to a person or the finding is a record in a log.

Scans over WinRM, by HTTP and by HTTPS, gave the same alerts as over SSH. A wrong password and an account
without administrator rights were refused with a clear message.

## False alarms

First scans of six clean test servers (Ubuntu 26.04 three times, one of them with Docker, PostgreSQL, nginx,
Redis, PHP and Postfix; Rocky 9.9, Debian 12 and Alpine 3.24):

- **High or medium: none that were wrong.** Each server had an alert about guessed passwords. Those were real: they came from our own
  tests.
- **Low: three, all on Rocky.** Its firewall and SELinux helpers keep code in a memory file that an attacker
  could use too, so Driftkey shows them as low.

Test servers have few of the jobs that people write by hand, so we also tried the rule for first scans on lines
as people and attackers write them. Its first version did badly: it raised an alert for jobs that only
write a log to `/tmp`. We rewrote it and tried both versions on 62 new lines:

| | Old rule | New rule |
|---|---|---|
| Ordinary jobs wrongly reported (22 lines, each as a job and as a service) | 12 of 44 | 0 of 44 |
| Attackers' jobs not reported | 29 of 40 | 10 of 40 |

We then fixed those ten as well, such as programs started through `xargs` or `su -c`. That is no longer a fair test, because we had seen
the lines. Expect it to miss others.

## Kubernetes

On Ubuntu 26.04 with k3s 1.37.4 (one node), next to Docker, PostgreSQL, nginx, Redis and PHP, Driftkey found all 37
attacks: the 33 above and the four made for Kubernetes. A first scan of the clean node raised no wrong alert.

| Kubernetes attack | Found by |
|---|---|
| A pod with power over the host that works in the host's own files | K1, K2 |
| A pod started from a file in the node's manifests folder | K3 |
| Administrator credentials that everyone on the node can read | K5 |
| An extra program among the network plugins | K6 |

The response guides for these, run for real, removed the attack each time. K4, the kubelet's settings, was only tried by hand.
Other kinds of Kubernetes and clusters with several nodes were not tested.

## AI

Measured with llama3.1 8B on made-up cases. Other models, Claude included, were not measured.

| Task | Result |
|---|---|
| Hunting for a threat report | 9 of 9 right |
| Questions about a case | 12 of 20 right, and 2 of the 5 it had not been tuned on |

Do not rely on a small model for questions about a case. Go by the records shown with the answer.

## Not tested

- Real attackers, real malware and real company servers.
- Intel and AMD (x86_64) processors, except Ubuntu 22.04 and 24.04 and Windows Server on GitHub's machines.
- Windows with an antivirus program other than Defender, in a domain, or older than Server 2022 and Windows 11.
- Several attacks at once by someone who knows Driftkey and tries to avoid it. Someone with root can lie to any scan.

## Repeat it

The Windows tests run on GitHub (`.github/workflows/windows.yml`, scripts in `lab/windows`). The Linux lab needs a Mac with Apple silicon and [Lima](https://lima-vm.io). Use throwaway machines: it plants
attacks on them.

```
lab/lab.sh distro debian-12     # a new machine, every attack, then deleted
lab/lab.sh first dk-<name>      # attacks planted before the first scan
lab/lab.sh ways dk-<name>       # compare the ways of scanning
lab/guides.sh dk-<name>         # run the response guides for real
```

The lines used for the first-scan rule are in `internal/baseline/firstscan_corpus_test.go`.
