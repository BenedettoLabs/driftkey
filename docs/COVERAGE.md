# Driftkey coverage

What Driftkey has been run against, what it is written to handle, and what it
misses. Last updated 2026-12-13.

## Distributions

**Tested** means the lab attack scenarios passed on a live system. **Not
tested** means Driftkey has code for that family's paths and tools but has not
been run there, so treat results with caution.

| Distribution | Architecture | Status |
|---|---|---|
| Ubuntu 26.04 LTS | arm64 | **Tested** |
| Ubuntu 20.04, 22.04, 24.04 | any | Not tested |
| Debian 11, 12, 13 | any | Not tested |
| RHEL, AlmaLinux, Rocky, Oracle Linux 8, 9, 10 | any | Not tested |
| Fedora | any | Not tested |
| openSUSE and SLES 15, 16 | any | Not tested |
| Alpine 3.x | any | Not tested |
| Arch Linux | any | Not tested |
| CentOS 6 and 7, Ubuntu 18.04 and older | any | Not tested, see old systems below |
| Any distribution on x86_64 | x86_64 | Not tested |

FreeBSD, macOS and Windows targets are not supported.

## What is collected, by family

"Yes" is tested. "Code" means handled but not tested. "No" is a gap.

| Data | Ubuntu 26.04 | Debian | RHEL family and Fedora | SUSE | Alpine | No systemd (SysV, OpenRC) |
|---|---|---|---|---|---|---|
| Processes (`/proc`) | Yes | Code | Code | Code | Code | Code |
| Network sockets (`ss`) | Yes | Code | Code | Code | Code | Code |
| Network sockets (`netstat`, when there is no `ss`) | Code | Code | Code | Code | Code | Code |
| Accounts in `/etc/passwd` | Yes | Code | Code | Code | Code | Code |
| System cron (`/etc/crontab`, `/etc/cron.d`) | Yes | Code | Code | Code | Code | Code |
| User crontabs | Code | Code | Code | Code | Code | Code |
| systemd services and timers | Yes | Code | Code | Code | n/a | n/a |
| Init scripts (`/etc/init.d`, content hash only) | n/a | Code | Code | Code | Code | Code |
| SSH `authorized_keys` | Yes | Code | Code | Code | Code | Code |
| Startup files and sudo rules | Yes | Code | Code | Code | Code | Code |
| Kernel modules | Yes | Code | Code | Code | Code | Code |
| Set-user-ID programs | Yes | Code | Code | Code | Code | Code |

## Known gaps

- Accounts from LDAP, SSSD or other directory services are not listed.
- Not collected: `at` jobs, the scripts in `/etc/cron.hourly` and its
  siblings, `/etc/anacrontab`, and OpenRC runlevel settings.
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
