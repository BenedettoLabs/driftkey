# Installs and starts Windows' own OpenSSH server for the trial, reachable
# from this machine only. For GitHub's throwaway runners and nothing else.
$ErrorActionPreference = 'Stop'

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This changes the machine it runs on, so it only runs on GitHub-hosted runners.'
}

if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {
    Write-Host 'The OpenSSH server is already installed.'
    Stop-Service -Name sshd -Force
} else {
    # The feature comes from Windows Update, whose service the image may have
    # turned off.
    try { Set-Service -Name wuauserv -StartupType Manual } catch { Write-Host "wuauserv: $_" }
    foreach ($try in 1..3) {
        try {
            Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Host
            break
        } catch {
            Write-Host "Attempt $try to install the OpenSSH server failed: $_"
            if ($try -eq 3) {
                Get-Content "$env:SystemRoot\Logs\DISM\dism.log" -Tail 40 -ErrorAction SilentlyContinue | Out-Host
                throw
            }
            Start-Sleep -Seconds 20
        }
    }
}

# Installing adds a rule that opens port 22 to the network.
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule

# The configuration is written before the first start, so the server never
# listens on another address. The folder gets the rights sshd itself gives it:
# full for SYSTEM and Administrators, read for logged-in users.
$dir = Join-Path $env:ProgramData 'ssh'
$config = Join-Path $dir 'sshd_config'
if (-not (Test-Path -LiteralPath $dir)) {
    New-Item -ItemType Directory -Path $dir | Out-Null
    icacls.exe $dir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-11:(OI)(CI)RX'
    if ($LASTEXITCODE -ne 0) { throw 'icacls failed' }
}
$from = $config
if (-not (Test-Path -LiteralPath $from)) { $from = "$env:SystemRoot\System32\OpenSSH\sshd_config_default" }
$lines = @(Get-Content -LiteralPath $from | Where-Object { $_ -notmatch '^\s*(Port|ListenAddress|AddressFamily)\s' })
# ASCII, because sshd cannot read a file that starts with a byte order mark.
Set-Content -LiteralPath $config -Encoding Ascii -Value (@('Port 22', 'ListenAddress 127.0.0.1') + $lines)

Set-Service -Name sshd -StartupType Manual
Start-Service -Name sshd

$listening = @()
foreach ($try in 1..20) {
    $listening = @(Get-NetTCPConnection -State Listen -LocalPort 22 -ErrorAction SilentlyContinue)
    if ($listening.Count -gt 0) { break }
    Start-Sleep -Seconds 1
}
$addresses = @($listening | ForEach-Object { $_.LocalAddress } | Sort-Object -Unique)
if ($addresses.Count -ne 1 -or $addresses[0] -ne '127.0.0.1') {
    Stop-Service -Name sshd -Force
    throw "The server should listen on 127.0.0.1 only, not on: $addresses"
}

$file = Get-Item -LiteralPath "$env:SystemRoot\System32\OpenSSH\sshd.exe" -ErrorAction SilentlyContinue
Write-Host "sshd $($file.VersionInfo.ProductVersion) listens on 127.0.0.1:22"
