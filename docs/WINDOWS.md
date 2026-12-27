# Windows hosts

Driftkey scans Windows hosts as it scans Linux ones: from afar, with fixed read-only commands and nothing
installed. It uses Windows PowerShell 5.1, which Windows 10, Windows Server 2016 and everything newer have.
What it was tested on is in [COVERAGE.md](COVERAGE.md).

## Two ways to connect

| | SSH | WinRM |
|---|---|---|
| On by default | no; it is an optional part of Windows | on servers since 2012, not on Windows 10 and 11 |
| Driftkey signs in with | a key | a password |
| Port | 22 | 5986 (HTTPS) or 5985 (HTTP) |
| Entries it leaves in the Security log | many, where Windows logs the use of privileges | few |
| Jump hosts | yes | no |

Either way the account has to be an administrator to see everything. Over WinRM, Windows lets only
administrators run commands. Over SSH another account works, but the scan sees less and says so.

**A computer you cannot reach:** use the [collection script](OFFLINE.md).

## Prepare a host

Make the script, read it, and run it on the Windows host in PowerShell opened with "Run as administrator":

```sh
driftkey setup --windows --from <this computer's IP> > setup-target.ps1   # SSH
driftkey setup --winrm --from <this computer's IP> > setup-target.ps1     # WinRM
```

```
powershell -NoProfile -ExecutionPolicy Bypass -File setup-target.ps1
```

It creates an administrator named `driftkey`, opens the port only to the address you gave, and prints what to
compare when Driftkey asks whether to trust the host. Its first lines say what it changes and how to undo it.
The dashboard makes the same scripts under **Hosts**, **Add hosts**.

The WinRM script also sets `LocalAccountTokenFilterPolicy`, as Windows' own `Enable-PSRemoting` does: without it a
local administrator has few rights over the network. The setting is for every local administrator of that
computer. If you do not want it, use SSH, or a domain account that is an administrator there.

Whoever has the key or password of that account controls the host. Windows has nothing like the locked setup
for Linux. Protect it like any administrator's, and give every host its own password.

At the first contact over SSH, Driftkey shows the command to compare the key on Linux. On Windows it is:

```
ssh-keygen -lf C:\ProgramData\ssh\ssh_host_ed25519_key.pub
```

## Add a host over WinRM

Put the password alone on the first line of a file that only you can read:

```sh
mkdir -p ~/.config/driftkey && (umask 077; cat > ~/.config/driftkey/web01-password)   # paste, Enter, Ctrl+D
```

Then add the host in the dashboard with **Connect over: WinRM over HTTPS**, or import a list:

```
name,address,user,password_file,connect
web01,192.0.2.20,driftkey,~/.config/driftkey/web01-password,winrm
db01,192.0.2.21,CORP\scanner,~/.config/driftkey/corp-password,winrm-http
```

- `winrm` is HTTPS. If this computer does not already trust the certificate, Driftkey shows its thumbprint, asks
  once, and refuses the host if the key changes later.
- `winrm-http` is for hosts that only have the usual listener on port 5985. Everything after the sign-in is
  encrypted with keys from it. Driftkey refuses to go on without that encryption.
- The sign-in is NTLMv2. The password itself is never sent, but whoever poses as the host over plain HTTP
  could try to guess it from what is sent, so prefer HTTPS and use a long password. Kerberos is not supported,
  so accounts in "Protected Users" and domains that forbid NTLM do not work.
- Driftkey stores where the password file is, never the password.

## What it looks at

Processes, programs and their signatures, network connections, accounts and administrators, SSH keys, services,
drivers, scheduled tasks, logon entries in the registry and Startup folders, WMI subscriptions, logins,
emptied logs, and the state of Microsoft Defender and Remote Desktop. The checks W1 to W14 are listed in the
[README](../README.md#checks). Changes since the last scan are reported as on Linux.

Each alert comes with steps for looking closer and for removing what was found, written for Windows.

## What it does not see

- What an attacker with administrator rights hides from Windows itself, such as with a rootkit.
- Files in general: only those that run, or that start by themselves.
- The content of memory, browser extensions, Office macros, and changes to group policy or Active Directory.
- Settings of accounts that are not signed in: their registry is not loaded. Driftkey then keeps what it saw there last.

## What a scan leaves behind

A scan itself changes nothing. It does read programs to check their signatures, and that can make an antivirus
program notice a harmful one and **remove it, along with the evidence**. The hash of the file is in the scan. If you
need the file itself, copy it from the antivirus program's quarantine.

Windows notes a scan in its own logs: a login, the PowerShell scripts (about 260 KB of
text in the PowerShell log) and, on some servers, the use of privileges.

That last one can be a lot. Where Windows records it (the audit setting "Sensitive Privilege Use"), as on our Server 2022 and 2025 test machines, a scan over SSH
added up to 9,500 entries to the Security log, nearly all from checking the signatures of programs and drivers.
A full log drops its oldest entries, so **many scans could push out what you need for an investigation**. On
such a server:

- use WinRM, which added 150 to 240 entries for the same scan, or
- make the Security log bigger, or send it to another computer.

On Windows 11, where that setting was off, a scan over WinRM added about 15 entries.
