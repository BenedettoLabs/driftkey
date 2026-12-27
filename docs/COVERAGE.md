# Driftkey coverage

What Driftkey has been run against, what it is written to handle, and what it
misses. Last updated 2026-12-26. What the tests found is in [RESULTS.md](RESULTS.md).

## Distributions

**Tested** means a clean first scan ran with no collector errors and the lab attack
scenarios that existed at the time (at least eleven) were detected, on a minimal cloud
image unless noted. Today's scenarios (33, and 4 for Kubernetes) were run on Ubuntu 26.04, Rocky Linux 9.9,
Debian 12 and Alpine, each with those that apply there; the others have not been repeated since. **Not tested**
means Driftkey has code for that family's paths and tools but has not been run
there, so treat results with caution. Tests were on arm64 unless noted.

| Distribution | Kernel tested | Status |
|---|---|---|
| Ubuntu 26.04 LTS | 7.0 | **Tested** |
| Ubuntu 20.04 LTS | 5.4 | **Tested** |
| Rocky Linux 9.9 | 5.14 | **Tested** |
| Fedora 45 | 7.2 | **Tested** |
| openSUSE Leap 15.6 | 6.4 | **Tested** |
| Alpine 3.24 (no systemd, no `ss`) | 6.18 | **Tested** |
| Ubuntu 22.04 LTS | 5.15 | **Tested**; also on x86_64 on a GitHub runner |
| Ubuntu 24.04 LTS | 6.8 | **Tested**; also on x86_64 on a GitHub runner |
| Debian 12 | 6.1 | **Tested** |
| Debian 11 | | Not tested: the image did not boot on the test machine |
| Debian 13 | 6.12 | **Tested** |
| RHEL, AlmaLinux, Oracle Linux 8 | | Not tested: AlmaLinux 8 did not boot on the test machine |
| RHEL, AlmaLinux, Oracle Linux 9, 10 | | Not tested (Rocky 9 is closely related) |
| SLES 15, 16 | | Not tested (openSUSE Leap 15.6 is closely related) |
| Arch Linux | | Not tested |
| CentOS 6 and 7, Ubuntu 18.04 and older | | Not tested, see old systems below |
| Other distributions on x86_64 | | Not tested |

FreeBSD and macOS targets are not supported.

## Windows

| Windows | SSH | WinRM | Notes |
|---|---|---|---|
| Server 2022 | **Tested** | **Tested** | x86_64, GitHub's machines |
| Server 2025 | **Tested** | **Tested** | x86_64, GitHub's machines |
| Windows 11 | **Tested** | **Tested** | arm64, GitHub's machines |
| Server 2016, 2019, Windows 10 | | | Not tested; they have the PowerShell Driftkey needs |
| Server 2012 R2 and older | | | Not supported without PowerShell 5.1; not tested with it |

Those machines are in no domain. They come with Microsoft Defender off or told to skip whole drives; with it fully
on, scans over SSH and WinRM and the collection script worked and it did not object to them. Not tested: a domain
network and its accounts, other antivirus programs (one may object to PowerShell scripts started from afar),
Windows in another language, and ordinary people's computers with their many programs. How to connect,
and what Driftkey does not see on Windows, is in [WINDOWS.md](WINDOWS.md).

## What is collected, by family

"Yes" is tested. "Code" means handled but not tested. "n/a" does not apply.

| Data | Ubuntu | Rocky, Fedora | openSUSE | Alpine | Debian, Arch, SysV |
|---|---|---|---|---|---|
| Processes (`/proc`) | Yes | Yes | Yes | Yes | Code |
| Network sockets (`ss`) | Yes | Yes | Yes | n/a | Code |
| Network sockets (`netstat`, when there is no `ss`) | Code | Code | Code | Yes | Code |
| Accounts in `/etc/passwd` | Yes | Yes | Yes | Yes | Code |
| System cron (`/etc/crontab`, `/etc/cron.d`) | Yes | Yes | Yes | n/a | Code |
| User crontabs | Yes | Yes | Yes | Yes | Code |
| systemd services and timers | Yes | Yes | Yes | n/a | Code |
| systemd drop-ins and generators | Yes | Yes (Rocky) | Code | n/a | Yes (Debian 12) |
| systemd socket and path units, all `Exec` lines, packaged units' commands, `/etc` and `/usr/lib` user folders | Code | Code | Code | n/a | Code |
| Init scripts (`/etc/init.d`, content hash only) | n/a | n/a | n/a | Yes | Code |
| SSH `authorized_keys` | Yes | Yes | Yes | Yes | Code |
| Startup files and sudo rules | Yes | Yes | Yes | Yes | Code |
| Kernel modules | Yes | Yes | Yes | Yes | Code |
| PAM rules, SSH server settings, udev rules, cron script folders | Yes | Yes (Rocky) | Code | Yes | Yes (Debian 12) |
| Login message scripts, package hooks, `at` jobs | Code | Code | Code | Code | Code |
| `.bash_aliases`, `/etc/modprobe.d` | Yes | Yes (Rocky) | Code | Yes | Yes (Debian 12) |
| `.bash_logout` | Code | Yes (Rocky) | Code | Code | Yes (Debian 12) |
| SSH login scripts (`/etc/ssh/sshrc`, `~/.ssh/rc`), `/etc/modules-load.d` | Code | Code | Code | Code | Code |
| Set-user-ID programs | Yes | Yes | Yes | Yes | Code |

The process memory checks (P6 to P8) were also run on Ubuntu 22.04 and 26.04, Debian 12 and Alpine, which cover
the `awk` of Ubuntu and Debian (mawk, gawk) and of BusyBox.

To repeat the tests: `lab/lab.sh distro <lima-template> ...`

**False-alarm testing.** Two lab servers were filled with ordinary software and scanned,
and each alert was checked by hand: Docker and rootless Podman containers, a custom Go
program (including a deploy that overwrites it while running), Python, Node, Java and PHP
applications, a port forwarder, Postgres, nginx, Postfix, and developer tools such as
virtual environments, browser downloads and version managers. Everything left over is
low or medium severity. The setups are in `lab/provision/busy.sh` and `busy2.sh`.

## Kubernetes nodes

Driftkey looks at a node as a Linux host, over SSH. It does not talk to the cluster: it makes no API
requests, does not run `kubectl`, and does not read or keep kubeconfig files or service account
tokens (K5 looks only at who may read them). The credentials on a control plane node are usually those
of the cluster's administrator. A tool that only looks should not use them, and a copy in Driftkey's
database would be one more thing to steal. So Driftkey does not see roles, secrets, admission
settings, the audit log, or pods on nodes you do not scan. Scan every node.

| Set-up | Status |
|---|---|
| k3s 1.37, one node, containerd | **Tested** on Ubuntu 26.04 |
| kubeadm, RKE2, MicroK8s, k0s with containerd | Code, from their documentation |
| CRI-O | Code |
| Docker as the runtime (cri-dockerd) | Containers are not named; K2 does not work |

It reads the runtime's state files of running containers, the manifests folders, the CNI folders,
the kubelet's settings and the rights of the credentials files. From the state files and manifests only names, images,
rights and mounted folders leave the host, never environment variables or arguments. This needs root.
On a host without Kubernetes the step ends at once.

What to know:

- Programs in pods are known by image name and program, without tags and numbers. Another program in an
  image that is known is reported (X1, low). A changed image under the same name is not, and neither is
  the same program in another workload or in a container that has no name.
- An alert about a program in a container that you accept is accepted for the same program elsewhere on
  that host too, as before.
- Set-user-id programs in unpacked images are not looked at, as long as only root can enter the
  runtime's folder. One that a container writes to a mounted folder of the host is found.
- K1 (pod on the host) compares the process's root folder with the host's. Not noticed: a process that also leaves its
  pod's control group (for example one started through cron, systemd or SSH on the host, which other
  checks look for), one that ended before the scan, one that only reads or writes files through a mount, and a
  program named like a container runtime in a system folder.
- K2 (power over the host) knows mounts of `/`, the runtime's socket or a folder with it, a list of system folders,
  privileged containers, CAP_SYS_ADMIN, and the host's processes. Not noticed: other rights (such as CAP_SYS_PTRACE or
  CAP_SYS_MODULE), devices, folders that are not on the list, a container that ended before
  the scan, and rights in the cluster itself. A new container that takes the namespace, workload, container and image name of
  a known one passes when it has no more power.
- K3 (manifests) reads the usual folders, not one set with `staticPodPath` or `--pod-manifest-path`,
  nor manifests from a URL. A changed manifest that keeps its image and rights is medium, even if its
  command changed; a changed one of k3s or RKE2 itself is then low.
- K4 (kubelet) reads the usual settings files and the command line, not other files named with `--config`.
  High needs both an anonymous login and no authorization. Firewalls are not considered.
- K5 (credentials) knows the usual files. It does not notice files that a group can read, or copies in
  home folders and backups.
- K6 (CNI) compares the usual folders. A change is noticed, not judged: a program with a plugin's
  name has to be compared with the right one. Settings with the credentials of a network add-on change often and are left out.
- Someone with root on the node can change the state files, so that a container has another name
  or seems to have no rights.

## Known gaps

- A scan of the computer Driftkey runs on (`--local`) leaves out Driftkey's own processes: its
  scripts, the `sudo` that started it, and every process running the same program file. Someone who
  controls that computer can hide behind this or change what Driftkey says; scan it over SSH too.
- A collected file ([OFFLINE.md](OFFLINE.md)) leaves out the collection script and what it started,
  as the file itself names them. Whoever controls the server controls what the file says.
- A program replaced by a package update or a deploy while it is still running is
  reported at low or medium severity until it is restarted. If the update removed the
  file or moved it, as a new version folder does, it still shows as a deleted program.
- A web shell that runs only ordinary-looking commands (no download, network tool or
  look around the machine) is rated medium, or low behind java or node, because
  those servers start shells on purpose all the time.
- A program started by systemd with the network connection as its input (a socket-
  activated script) looks like a bind shell and is reported as critical.
- Busy machines can raise alerts for legitimate agents that run from `/tmp` or hand a
  script a network socket.
- Ordinary changes are rated lower, not hidden: a new kernel module without the kernel's mark for
  unsigned or outside modules, a service account with no login shell, and a second name for a
  packaged service that the service itself asks for are low. A rootkit that clears its own mark would be rated low too. When the
  accepted random port (UDP, or local TCP) of a service known to do so, such as containerd, haproxy or
  rpc.statd, is gone and it has another one, the new port is
  accepted without an alert, unless there are more new ones than are gone.
- Changes that came with installed software are shown together, for example "Installed or updated
  docker-ce, containerd.io: 12 changes". A change belongs to an installation only when all of this holds:
  it is rated low or medium and is not a detection; the package was installed or updated since the
  scan before; and the file is exactly what the package holds, by the host's dpkg or rpm records
  (for a running program, its program file), belongs to root and is not writable for others. A link to
  a unit counts only in `/etc/systemd/system` and when the unit asks for that name. A
  service account belongs to the package of the same name. Packages installed within 5 minutes of each
  other are one installation. Open ports stay on their own, because any user can have an installed program open one, and so
  do the services of snaps. Newly loaded kernel modules that are
  files of an installed kernel package are a group too; they are matched by name, so a rootkit that takes
  the name of a packaged module and clears its mark would be in it. When a later scan finds that a file is no longer the package's, the change is on its own again. Nothing is hidden or rated lower, and
  each change can still be decided alone. It does not say that a package is good: someone with root can install a package they
  made, or change the records, so check that you know the packages. Alpine keeps no install times, so
  nothing is grouped there, and `--no-packages` turns it off.
- Driftkey does not scan process memory for malware. It reads what the system reports
  about each process: whether a debugger is attached (P6), which executable libraries are
  loaded from deleted files, temporary or hidden folders, or memory (P7), and whether
  `LD_PRELOAD` or `LD_AUDIT` is set in its own environment (P8), as well as programs
  started from memory or whose file was deleted (P1), libraries forced in through
  `/etc/ld.so.preload` (S5), new kernel modules (S6), and a hijacked service that starts a
  shell or hands one a network connection (P3, P5). It does not scan for malware signatures.
- Code in memory that comes from no file (P11): only its size and kind are read, never the code. Java, Node,
  .NET, PHP, browsers, PCRE searches and many others make such code all the time, so a process that has a known
  code generator loaded, or is one by name, is not reported. **Code injected into one of those is not noticed**, and an
  intruder can load such a library, or take such a name, to be left out. Code written over a program's own
  file mapping, or run from a file or a memory file (P7 has those), or that is made executable only for a moment, is not seen
  either. Programs packed with UPX look like hollowed ones. Medium findings are for programs Driftkey does not know; mark them as
  expected if they have a script engine. Without root only the scanning account's own processes are read, and `--no-memory` turns it off.
- Hidden processes (P9): Driftkey reports mounts over `/proc/<pid>`, and processes that a
  cgroup lists and that open by number but are missing from the `/proc` listing. A kernel
  rootkit that also filters direct opens is not detected, and neither is one that removes
  the process from the cgroup lists. The cgroup comparison needs root and the host's PID
  namespace; a scan without root, inside a container or on a host without cgroups (such as
  Alpine) skips it and only looks at mounts.
  Only mounts visible to the scanning session are seen.
- Packet and raw sockets (P10): read from `/proc/net/packet`, `raw` and `raw6` of every network
  namespace with a process in it (at most 64). Without root only the scanning account's own processes are
  seen. A program named and placed like a known network program is not reported, unless its filter is
  a known bad one, no package installed it (S9) or it differs from its package (S8); a sniffer inside such a
  process, for example a library loaded into it, is not noticed. Neither are eBPF programs (which can
  look at packets without such a socket), sockets that only receive other protocols, unless the program is in a
  temporary or hidden folder, or a sniffer that runs between two scans. The filter is only known where the
  host has `ss` and its kernel already supports asking for filters (a scan does not make it load the module for
  that), and for packet sockets of the host's own network; one that waits for another number than the three known from
  BPFDoor is not called bad. A self-made monitoring program is reported once, until you mark it as expected.
- Changed programs (S8): the files in the `bin` and `sbin` folders and below `/usr/lib/.../bin`,
  PAM modules, shared libraries, `/usr/libexec` and the programs of systemd, OpenSSH and sudo
  are compared with the hashes in the host's own dpkg, rpm or apk records. Someone with root
  can change those records too, or replace the tools that do the comparing, so a clean result
  is not proof. Files elsewhere that a command is a link to are compared too. Not noticed: a
  command that is a link pointed at another packaged program, packages without recorded hashes, settings files, kernel modules,
  helpers elsewhere in `/usr/lib` (such as `/usr/lib/apt/methods`), and scripts of Python, Perl
  and the like outside those folders. Without root, programs that only root can read are not
  compared. While root is installing packages, a file written in the last 15 minutes is left
  out and the scan says so. Files that guard the host, such as `sshd`, are left out only if the
  package records change during the scan. Someone with root can fake both, so scan again when
  a scan says packages were being installed. Hosts with prelinked programs (some very old Red Hat systems) will
  raise false alarms. Not available on Arch and
  other systems without dpkg, rpm or apk. It reads every such file once per scan at low
  priority (up to 6 seconds on the test machines) and stops after about 35 seconds, with the
  programs and libraries that guard the host first; the scan says when it did not finish.
  More than ten changed programs at once are one medium finding, which names the 20 that changed
  last and says how many it leaves out. Up to 20 scripts and 20 programs of services running
  now stay alerts of their own, so that changing many files at once does not hide them.
- Programs no package installed (S9): the `bin` and `sbin` folders below `/` and `/usr`, and the
  folders of PAM modules. A packaged link that was replaced by a file, or now leads to a file no
  package installed, is reported as well. `/usr/local` is meant for such programs and is not looked at, nor are
  shared libraries and other folders. A program that an administrator or an installer script put
  in `/usr/bin` is reported too, once, until you mark it as expected. A link to a packaged settings file is not noticed. It uses the same package
  records as S8, with the same limits.
- Locked files (S10): files made unchangeable or append-only with `chattr`, in fixed places: cron,
  systemd and init folders, `/etc/ssh` and `.ssh` folders, account, sudo and PAM files and modules, the
  loader's settings, shell startup files, and `/tmp`, `/var/tmp` and `/dev/shm` down to four levels.
  Not looked at: web roots, `/usr/bin` and other places, and `/etc/resolv.conf`, which people lock on purpose. Locked files of one sort are one finding, which
  names at most 20 of them, and locking one more raises it again. It needs `lsattr` on the host and a file
  system that keeps these settings; without them the scan says so. Someone with root can
  replace `lsattr`, or keep a file in place by other means, such as a read-only mount or a program that writes it again.
- Hidden kernel modules (S11): `/proc/modules`, `/sys/module` and `/proc/kallsyms` are compared, all as the
  kernel itself shows them. Most public rootkits leave `/proc/modules` only, and are found. One
  that removes itself from all three is not, unless it left the mark for outside or unsigned modules behind:
  that mark stays until the next restart, but a rootkit with kernel rights can clear it. It is also there after an ordinary driver
  was tried and unloaded, so alone it is medium. Marks for test-stage drivers of the kernel itself, livepatches and
  errors are not reported. eBPF rootkits are no modules and are not noticed, nor is code patched into the running kernel, nor
  a kernel without `/sys/module` entries. A module that is loaded and unloaded all the time could look like a difference twice in a row; none did in the tests.
- Logins (L1, and the logins shown with an incident): read from the systemd journal, or from
  `auth.log`, `secure` or `messages` and the newest rotated copy that is not compressed, for the
  last 7 days. Only OpenSSH is read, not Dropbear, nor console logins, `su` or other services.
  Someone with root can change the log. In the plain files (not the journal) other accounts on
  the host may be able to write made-up lines, which can also hide guessing. Guessing from many addresses at once (such as an IPv6 network), or with
  more than 6 hours between tries, is not noticed, nor is a guessed password used later from
  another address. Logins that keep following about the same number of wrong passwords, and
  logins that keep coming from an address that mostly tries other accounts, are one finding a month; once
  you accept it, a similar attack from that address is not raised again until the next month. Of guessed logins, 50 for each scan are
  reported one by one (those with the most wrong passwords and the latest), and one finding counts the rest. Without root the log can usually not be read; the incident then says so.
- Logging turned off (L2): the usual history files of accounts that can log in, the usual files
  in `/var/log`, and four logging services under systemd. Not noticed: a text log
  that was emptied or edited, history turned off by a variable such as `HISTFILE`, changed audit rules, a changed
  `rsyslog` or journal setting, a service that was disabled before the last restart of the host or
  whose package was removed, and services on hosts without systemd.
- Erased login records (L3): an erased login is only noticed while its session is open, and only
  on hosts that keep `/run/utmp` (newer Ubuntu and Alpine do not). Sessions without a terminal,
  such as `ssh host command`, are never in these records, and an intruder who erases both files
  is not noticed. When all records from before the login are gone too, the alert is only medium,
  because some log rotations do that; with an older file present, nothing is reported. Records overwritten with zeros are noticed until the file is rotated.
- Deleted libraries in `/usr` and `/lib` (what a package update leaves) are not reported.
  A program that overwrites its own environment, as Redis and some other servers do,
  hides its `LD_PRELOAD` setting from P8.
- A shell or tool is recognised by its process name or its program file's name. A copy
  under another file name is recognised only by the place it runs from (P2).
- Scripts in odd places (P2): the script is read from the process's command line, which a
  process can rewrite. A relative path is read from the folder the process is in now, so a
  script that changed folders can be missed, or placed wrongly; without root that folder is
  known only for the scanning user's own processes. Not noticed: a link in an ordinary folder
  that leads to a script in a bad one, code given with `-c` or `-e`, a script sent
  over standard input, Python modules started with `-m`, libraries a script loads, and
  other interpreters (such as Deno, Bun, awk and R). Scripts in the folders of developer tools
  (`~/.nvm`, `~/.pyenv`, `~/.rbenv`, `~/.cargo`, `~/.npm`, `~/.vscode-server`, `~/.cache/pip`,
  `.venv` and similar) are rated low and those in `~/.local` medium, not hidden: an attacker
  can use the same folders. Except for `.venv`, they count only below `/home/<user>` and `/root`.
- Whether a connection is a network or a local one is read from the kernel's tables for
  TCP, UDP, raw and ICMP sockets. Other kinds, such as SCTP and MPTCP, are not in them.
- Set-user-ID programs are looked for in `/usr`, `/opt`, `/srv`, `/home`, `/root`, `/tmp`,
  `/var`, `/dev/shm`, `/etc`, `/run`, `/boot`, `/mnt` and `/media`. Network mounts in the
  last five are skipped, as are file systems mounted there with `nosuid`. Local disks
  mounted there get at most 40 seconds; when that is not enough, the scan says so.
- `authorized_keys` files are read up to 512 KB and crontabs up to 256 KB. The scan
  reports a file that is bigger.
- Accounts from LDAP, SSSD or other directory services are not listed.
- Not collected: `/etc/anacrontab` and OpenRC runlevel settings.
- Files the system runs by itself are read from fixed places only. Not read: PAM module
  files themselves (only the rules that name them), PAM settings in `/usr/lib/pam.d`,
  files that `sshd_config` includes from outside `sshd_config.d`, udev rules in `/usr/lib`
  and `/usr/local/lib`, and dnf or yum plugins written in Python. Of udev and apt files,
  only those that run something are recorded.
- A risky line in these files is looked for in the first 400 lines that are not comments
  (in the first 256 KB), and in the first 512 bytes of each line. Any change to a file
  still shows. A script that hides what it runs, for example behind a variable, is not
  marked risky; it is still reported when it is new or changes.
- A PAM rule that lets someone in without a password is marked risky when it uses `pam_permit.so`,
  or ends the check with `pam_succeed_if.so` (except for the group `nopasswdlogin` of Debian's and
  Ubuntu's login screens). One that skips the password rule with `pam_succeed_if.so` or another
  module is not: stock files do that too, for example for smart cards.
- `~/.bash_aliases`, `~/.bash_logout`, `~/.ssh/rc` and `/etc/ssh/sshrc` are read like the other shell
  startup files: the first 60 lines that are not comments, for accounts in `/home` and `/root`. In
  `/etc/modprobe.d` only `install` and `remove` lines are judged, and those that only
  load or unload modules or turn one off (`/bin/true`) are ordinary. A module that is only named in
  `/etc/modules-load.d` is not judged. The same folders in `/run` and `/usr/lib`, and `/etc/modules`
  where `/etc/modules-load.d` does not link to it, are not read. On a host scanned by an
  older version, what is already in these places is not reported as new, only lines that look
  like an attacker's.
- Package updates and new snap packages change some of these files, which is then reported.
- Values that look like passwords or tokens are masked in the stored lines, shell startup
  files included (not sudo rules or the preload list). The masking goes by common patterns
  and will not catch every secret, and a startup line where masking would hide part of a
  command is kept as it is. Scans stored by an earlier version keep those lines in the
  database as the host wrote them; Driftkey masks them as it reads them back, so pages,
  reports, exports, AI requests and MCP answers show them masked. Text an AI had already
  written about them is not changed.
- systemd: only the `Exec` lines of unit and drop-in files are read. Timer schedules,
  `Environment=` and other settings are not, and units are not merged the way systemd
  merges them. Generators are read from the `/etc`, `/run` and `/usr/local` folders, not
  from `/usr/lib`, and not from home folders. A scan reports an error when a folder has
  more than 5000 unit files (200 generators), or a file has more than 32 `Exec` lines or
  a command longer than 2048 characters.
- `authorized_keys` is read only from the standard path in each home folder.
- Accounts whose login shell is not POSIX-style (such as `csh`) may not work
  as the scanning user.
- Without root or passwordless sudo, much less is visible.

## Old systems

These are likely problems, not confirmed ones:

- Very old SSH servers may not agree on a key exchange with Driftkey.
- Some old Red Hat sudo setups require a terminal for `sudo`, so Driftkey
  would scan without root.
- Old `ss` output is handled in the parser but has only been tested against
  sample text.
