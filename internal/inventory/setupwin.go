package inventory

import (
	"errors"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

var winNewUserRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,19}$`)

// WindowsSetupScript returns the PowerShell script that prepares a Windows
// host: an administrator account for Driftkey, and SSH with its key or, with
// winrm, WinRM over HTTPS with a password the script makes up. The person runs
// it; Driftkey never changes a target.
func WindowsSetupScript(publicKey, from, user string, winrm bool) (string, error) {
	if user == "" {
		user = DefaultScanUser
	}
	if !winNewUserRe.MatchString(user) || strings.EqualFold(user, "administrator") || strings.EqualFold(user, "guest") {
		return "", errors.New("choose a new user name of up to 20 letters, numbers, dashes and underscores")
	}
	from, err := sourceAddresses(from)
	if err != nil {
		return "", err
	}
	remote := "Any"
	if from != "" {
		remote = "'" + strings.ReplaceAll(from, ",", "', '") + "'"
	}
	text, line := winSetupSSH, ""
	if winrm {
		text = winSetupWinRM
	} else {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
		if err != nil {
			return "", errors.New("that is not an SSH public key")
		}
		line = "restrict"
		if from != "" {
			line += `,from="` + from + `"`
		}
		// Re-encoded, so nothing else in the input reaches the script.
		line += " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " driftkey"
	}
	text = strings.Replace(text, "@ACCOUNT@", winSetupAccount, 1)
	text = strings.NewReplacer("@USER@", user, "@LINE@", line, "@FROM@", remote).Replace(text)
	return strings.ReplaceAll(text, "\n", "\r\n"), nil
}

// winSetupAccount makes the account, or takes the one it made before.
const winSetupAccount = `$name = '@USER@'
$note = 'Reads this computer for Driftkey scans'
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$password = 'Dk1!' + (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
$secret = ConvertTo-SecureString $password -AsPlainText -Force
$old = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
if ($old) {
    # Only an account this script made before may be updated.
    if ($old.Description -ne $note) { throw "The user $name already exists and was not made for Driftkey. Choose another name." }
    Set-LocalUser -Name $name -Password $secret
} else {
    New-LocalUser -Name $name -Password $secret -Description $note -PasswordNeverExpires | Out-Null
}
$admins = (Get-LocalGroup -SID 'S-1-5-32-544').Name
if (-not (net.exe localgroup $admins | Where-Object { $_ -eq $name })) { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $name }
`

const winSetupSSH = `# Prepare this Windows computer for Driftkey scans over SSH. Read it, then run it
# in Windows PowerShell opened with "Run as administrator":
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File setup-target.ps1
#
# WHAT IT CHANGES:
#   - It installs Windows' own OpenSSH server if there is none, and starts it
#     with Windows.
#   - It creates the administrator "@USER@" with a long password that nobody
#     is shown. Driftkey logs in with its key.
#   - It adds that key to administrators_authorized_keys. Windows accepts the
#     keys in that file for every administrator, so treat Driftkey's key as
#     full access to this computer.
#
# TO UNDO: Remove-LocalUser @USER@, delete the line that ends in "driftkey"
# from C:\ProgramData\ssh\administrators_authorized_keys and, if you do not use
# SSH otherwise, Set-Service sshd -StartupType Disabled; Stop-Service sshd
#Requires -RunAsAdministrator
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

@ACCOUNT@
if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
    # Only the rule that came with it: one that was here before stays as it is.
    $rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if ($rule) { $rule | Set-NetFirewallRule -Profile Any -RemoteAddress @FROM@ }
    else { New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH SSH Server (sshd)' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -RemoteAddress @FROM@ | Out-Null }
}
Set-Service -Name sshd -StartupType Automatic
Start-Service -Name sshd

$file = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$lines = @()
if (Test-Path -LiteralPath $file) { $lines = @(Get-Content -LiteralPath $file | Where-Object { $_ -notmatch ' driftkey$' }) }
Set-Content -LiteralPath $file -Encoding Ascii -Value ($lines + '@LINE@')
# The server ignores the file when others may write to it.
icacls.exe $file /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The rights of the key file could not be set.' }

Write-Host "Driftkey can now scan this computer over SSH as $name."
Write-Host 'When Driftkey asks whether to trust it, compare with one of these:'
Get-ChildItem (Join-Path $env:ProgramData 'ssh\ssh_host_*_key.pub') | ForEach-Object { & "$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe" -lf $_.FullName }
`

const winSetupWinRM = `# Prepare this Windows computer for Driftkey scans over WinRM. Read it, then run
# it in Windows PowerShell opened with "Run as administrator":
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File setup-target.ps1
#
# WHAT IT CHANGES:
#   - It starts WinRM with Windows and lets it answer over HTTPS on port 5986,
#     with a certificate made here if there is no such listener yet.
#   - It creates the administrator "@USER@" and shows its password once.
#   - It sets LocalAccountTokenFilterPolicy, as Windows' own Enable-PSRemoting
#     does. Without it Windows gives local administrators few rights over the
#     network. It applies to every local administrator, so no two computers
#     should share an administrator password.
#
# TO UNDO: Remove-LocalUser @USER@; Remove-NetFirewallRule -Name driftkey-winrm
# and, if you do not use WinRM otherwise, Set-Service WinRM -StartupType Disabled;
# Stop-Service WinRM; Remove-ItemProperty
# HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System LocalAccountTokenFilterPolicy
#Requires -RunAsAdministrator
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

@ACCOUNT@
Set-Service -Name WinRM -StartupType Automatic
Start-Service -Name WinRM
$listener = Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Select-Object -First 1
if ($listener) {
    $thumbprint = (Get-ChildItem "WSMan:\localhost\Listener\$($listener.Name)" | Where-Object { $_.Name -eq 'CertificateThumbprint' }).Value
} else {
    $thumbprint = (New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(5)).Thumbprint
    New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $thumbprint -Force | Out-Null
}
Remove-NetFirewallRule -Name 'driftkey-winrm' -ErrorAction SilentlyContinue
New-NetFirewallRule -Name 'driftkey-winrm' -DisplayName 'WinRM over HTTPS for Driftkey' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -RemoteAddress @FROM@ | Out-Null
New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null

Write-Host "Driftkey can now scan this computer over WinRM (HTTPS) as $name."
Write-Host 'Put this password alone in a file on the computer that runs Driftkey, readable only by you. It is not shown again:'
Write-Host "  $password"
Write-Host 'When Driftkey asks whether to trust this computer, compare with this thumbprint:'
Write-Host "  $thumbprint"
`
