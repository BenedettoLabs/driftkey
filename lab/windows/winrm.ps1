# Scans this machine over WinRM, encrypted over HTTP and over HTTPS, as an
# administrator and as a plain user. For GitHub's throwaway runners only.
#Requires -Version 7
param([string]$Out = 'attack-results')
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This changes the machine it runs on, so it only runs on GitHub-hosted runners.'
}
$work = Join-Path $env:RUNNER_TEMP 'dk-winrm'
New-Item -ItemType Directory -Force $work, $Out | Out-Null
$dk = (Resolve-Path ./driftkey.exe).Path

# Nobody else reaches it; connections from the machine to itself pass.
New-NetFirewallRule -DisplayName 'dk-lab no WinRM from outside' -Direction Inbound -Action Block -Protocol TCP -LocalPort 5985, 5986 | Out-Null
powershell.exe -NoProfile -Command {
    Enable-PSRemoting -SkipNetworkProfileCheck -Force | Out-Null
    $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
    Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force
    New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force | Out-Null
    'service: AllowUnencrypted ' + (Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value + ', Basic ' + (Get-Item WSMan:\localhost\Service\Auth\Basic).Value + ', certificate ' + $c.Thumbprint
} | Out-Host

function Account([string]$Name, [string]$Group) {
    $p = 'Dk1!' + [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(20))
    Write-Host "::add-mask::$p"
    New-LocalUser $Name -Password (ConvertTo-SecureString $p -AsPlainText -Force) | Out-Null
    Add-LocalGroupMember -SID $Group -Member $Name
    [IO.File]::WriteAllText("$HOME\dk-$Name", "$p`n")
}
Account 'dkadmin' 'S-1-5-32-544'
Account 'dkuser' 'S-1-5-32-580'
# ---- the setup scripts, each run twice ----
$bad = @()
$key = Join-Path $work 'key'
ssh-keygen -q -t ed25519 -N '' -f $key
if ($LASTEXITCODE -ne 0) { throw 'no key was made' }
function Setup([string]$Name, [string[]]$Flags) {
    $f = Join-Path $work "$Name.ps1"
    [IO.File]::WriteAllText($f, ((& $dk setup --from 127.0.0.1 --user $Name @Flags) -join "`r`n") + "`r`n")
    foreach ($i in 1, 2) { $said = powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f 2>&1; $ended = $LASTEXITCODE }
    if ($ended -ne 0) { $script:bad += "setup script ${Name}: $($said -join ' | ')" }
    $said
}
Setup 'dksetssh' '--windows', '--key', "$key.pub" | ForEach-Object { Write-Host "WINRM setup over SSH: $_" }
$said = Setup 'dksetrm' '--winrm'
$p = "$($said | Where-Object { $_ -match '^  Dk1!' })".Trim()
if ($p) { Write-Host "::add-mask::$p"; [IO.File]::WriteAllText("$HOME\dk-dksetrm", "$p`n") } else { $bad += 'the setup script showed no password' }
$said | Where-Object { $_ -notmatch 'Dk1!' } | ForEach-Object { Write-Host "WINRM setup over WinRM: $_" }

Copy-Item $key "$HOME\dk-key"
[IO.File]::WriteAllText("$HOME\dk-wrong", "not-the-password`n")

$db = Join-Path $work 'winrm.db'
@('name,address,user,password_file,connect'
    'http-admin,127.0.0.1,dkadmin,~/dk-dkadmin,winrm-http'
    'https-admin,127.0.0.1,.\dkadmin,~/dk-dkadmin,winrm'
    'https-user,127.0.0.1,dkuser,~/dk-dkuser,winrm'
    'setup-winrm,127.0.0.1,dksetrm,~/dk-dksetrm,winrm'
    "setup-ssh,127.0.0.1,dksetssh,~/dk-key,ssh"
    'http-wrong,127.0.0.1,dkadmin,~/dk-wrong,winrm-http') | Set-Content "$work\hosts.csv" -Encoding ascii
& $dk hosts import "$work\hosts.csv" --store $db | Out-Host

foreach ($h in 'http-admin', 'https-admin', 'https-user', 'setup-winrm', 'setup-ssh', 'http-wrong') {
    $from = Get-Date
    $text = & $dk scan $h --no-ai --accept-new-host-keys --store $db --format json 2>"$work\err.txt"
    $code = $LASTEXITCODE
    $took = [math]::Round(((Get-Date) - $from).TotalSeconds, 1)
    if ($h -in 'http-wrong', 'https-user') {
        $said = "$(Get-Content "$work\err.txt" -Raw)".Trim()
        Write-Host "WINRM ${h}: exit $code, $said"
        if ($said -notmatch 'refused the user name or password|allows that only to administrators') { $bad += "${h}: $said" }
        continue
    }
    if ($code -notin 0, 2) { $bad += "${h}: exit $code, $(Get-Content "$work\err.txt" -Raw)"; continue }
    $text | Set-Content (Join-Path $Out "$h.json") -Encoding utf8
    $r = $text | Out-String | ConvertFrom-Json -Depth 50
    Start-Sleep 2
    $e = @(Get-WinEvent -FilterHashtable @{LogName = 'Security'; StartTime = $from } -ErrorAction SilentlyContinue)
    Write-Host "WINRM ${h}: $took s, $(@($r.findings).Count) alerts, $($e.Count) Security log entries ($(@($e | Where-Object Id -eq 4674).Count) of 4674)"
    foreach ($x in $r.errors) { Write-Host "WINRM     not complete: $x"; $bad += "${h}: $x" }
    $r.findings | ForEach-Object { Write-Host "WINRM     $($_.check_id) $($_.severity) $($_.title)" }
    if (Select-String -Path "$work\err.txt" -Pattern '.' -Quiet) { Get-Content "$work\err.txt" | ForEach-Object { Write-Host "WINRM     said: $_" } }
}
# Sending a script as input hung now and then in another way of connecting, so
# this is tried many times.
$times = @()
foreach ($i in 1..15) {
    $from = Get-Date
    $h = ('http-admin', 'https-admin')[$i % 2]
    $r = & $dk scan $h --no-ai --store $db --format json 2>"$work\err.txt" | Out-String | ConvertFrom-Json -Depth 50
    $times += [math]::Round(((Get-Date) - $from).TotalSeconds, 1)
    if (-not $r -or @($r.errors).Count) { $bad += "scan $i of ${h}: $(@($r.errors) -join '; ') $(Get-Content "$work\err.txt" -Raw)" }
}
Write-Host "WINRM 15 more scans took, in seconds: $times"

# ---- all of it once more with Microsoft Defender fully on ----
# These machines come with it off, or told to skip whole drives.
$d = Get-MpPreference
foreach ($x in $d.ExclusionPath) { Remove-MpPreference -ExclusionPath $x -ErrorAction Continue }
foreach ($x in $d.ExclusionProcess) { Remove-MpPreference -ExclusionProcess $x -ErrorAction Continue }
foreach ($x in $d.ExclusionExtension) { Remove-MpPreference -ExclusionExtension $x -ErrorAction Continue }
Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false -DisableIOAVProtection $false -ErrorAction Continue
foreach ($i in 1..12) { $m = Get-MpComputerStatus; if ($m.RealTimeProtectionEnabled) { break }; Start-Sleep 5 }
$d = Get-MpPreference
Write-Host "DEFENDER real-time $($m.RealTimeProtectionEnabled), behavior $($m.BehaviorMonitorEnabled), script scanning off: $($d.DisableScriptScanning), exceptions: $($d.ExclusionPath -join ' '), definitions of $($m.AntivirusSignatureLastUpdated)"
# Microsoft's harmless test text for script scanning, in two parts so that this
# file is not stopped itself.
$test = "'AMSI Test Sample: " + "7e72c3ce-861b-4339-8740-0ac1484c1386'"
$said = powershell.exe -NoProfile -Command $test 2>&1 | Out-String
$watching = $said -match 'ScriptContainedMaliciousContent|malicious content'
Write-Host "DEFENDER stops the test script: $watching"
if (-not $m.RealTimeProtectionEnabled -or -not $watching) { $bad += 'Defender could not be turned on, so scans with it were not tested' }
$began = Get-Date
foreach ($h in 'http-admin', 'https-admin', 'setup-ssh') {
    foreach ($i in 1, 2) {
        $from = Get-Date
        $r = & $dk scan $h --no-ai --store $db --format json 2>"$work\err.txt" | Out-String | ConvertFrom-Json -Depth 50
        Write-Host "DEFENDER ${h}: $([math]::Round(((Get-Date) - $from).TotalSeconds, 1)) s, $($r.counts.processes) processes, $(@($r.findings).Count) alerts"
        $r.findings | ForEach-Object { Write-Host "DEFENDER     $($_.check_id) $($_.severity) $($_.title)" }
        if (-not $r -or @($r.errors).Count) { $bad += "${h} with Defender on: $(@($r.errors) -join '; ') $(Get-Content "$work\err.txt" -Raw)" }
    }
}
$folder = Join-Path $work 'collected'
New-Item -ItemType Directory -Force $folder | Out-Null
[IO.File]::WriteAllText("$folder\collect.ps1", ((& $dk collect-script --windows 2>$null) -join "`r`n") + "`r`n")
Push-Location $folder
$said = powershell.exe -NoProfile -ExecutionPolicy Bypass -File collect.ps1 2>&1
$ended = $LASTEXITCODE
Pop-Location
$made = @(Get-ChildItem $folder -Filter 'driftkey-*')
Write-Host "DEFENDER collection script: exit $ended, $($made.Count) file, $($made[0].Length) bytes"
if ($ended -ne 0 -or $made.Count -ne 1) { $bad += "collection script with Defender on: $($said -join ' | ')" }
Start-Sleep 5
# Not ours: GitHub's machines run provjobd.exe from a temporary folder from the
# start, and Defender takes it for harmful once a scan reads it.
$found = @(Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1015, 1116, 1117, 1121; StartTime = $began } -ErrorAction SilentlyContinue | Where-Object Message -notmatch 'AMSI_Test|MpTest|Temp\\provjobd\.exe\d+\s')
Write-Host "DEFENDER objected $($found.Count) times"
foreach ($e in $found) { $bad += "Defender objected: $($e.Message -replace '\s+', ' ')" }

foreach ($n in 'dkadmin', 'dkuser', 'dksetssh', 'dksetrm') { Remove-LocalUser $n }
Remove-Item "$HOME\dk-*", "$env:ProgramData\ssh\administrators_authorized_keys"
Remove-NetFirewallRule -Name driftkey-winrm
if ($bad) { $bad | ForEach-Object { Write-Host "WINRM FAIL $_" }; exit 1 }
Write-Host 'WINRM all as expected'
# Or the exit code of the last program, a refused sign-in, fails the job.
exit 0
